/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.aws.greengrass.secretmanager;

import com.aws.greengrass.authorization.AuthorizationHandler;
import com.aws.greengrass.authorization.exceptions.AuthorizationException;
import com.aws.greengrass.config.ChildChanged;
import com.aws.greengrass.config.Topics;
import com.aws.greengrass.config.WhatHappened;
import com.aws.greengrass.dependency.ImplementsService;
import com.aws.greengrass.dependency.State;
import com.aws.greengrass.lifecyclemanager.PluginService;
import com.aws.greengrass.secretmanager.exception.NoSecretFoundException;
import com.aws.greengrass.secretmanager.exception.SecretManagerException;
import com.aws.greengrass.secretmanager.exception.v1.GetSecretException;
import com.aws.greengrass.secretmanager.model.v1.GetSecretValueError;
import com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult;
import com.aws.greengrass.util.Coerce;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import software.amazon.awssdk.aws.greengrass.GreengrassCoreIPCService;

import java.io.IOException;
import java.util.Collections;
import java.util.HashSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import javax.inject.Inject;

import static com.aws.greengrass.componentmanager.KernelConfigResolver.CONFIGURATION_CONFIG_KEY;
import static software.amazon.awssdk.aws.greengrass.GreengrassCoreIPCService.GET_SECRET_VALUE;

@ImplementsService(name = SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
public class SecretManagerService extends PluginService {
    public static final String SECRET_MANAGER_SERVICE_NAME = "aws.greengrass.SecretManager";
    public static final String SECRETS_TOPIC = "cloudSecrets";
    public static final String PERIODIC_REFRESH_INTERVAL_MIN = "periodicRefreshIntervalMin";
    public static final String PERFORMANCE_TOPIC = "performance";
    public static final String CLOUD_REQUEST_QUEUE_SIZE_TOPIC = "cloudRequestQueueSize";
    /*
     * One budget shared by the local store reload and the first download. Must stay well under the
     * service's startup timeout, which is 120s unless a recipe sets lifecycle.startup.timeout, and which also has
     * to cover the rest of startup(). Package-private and non-final only so a test can shorten it; production
     * never writes it.
     */
    static final int DEFAULT_INITIAL_SYNC_TIMEOUT_SECONDS = 100;
    static int initialSyncTimeoutSeconds = DEFAULT_INITIAL_SYNC_TIMEOUT_SECONDS;

    private static final ObjectMapper OBJECT_MAPPER =
            new ObjectMapper().configure(MapperFeature.ACCEPT_CASE_INSENSITIVE_PROPERTIES, true);

    private final SecretManager secretManager;
    private final AuthorizationHandler authorizationHandler;
    private Future<?> syncFuture = null;
    private final ScheduledExecutorService ses;
    // A one-shot download runs here, not on ses: ses has four threads shared with every service's lifecycle
    // timeout watchdog, and a download blocked on an unreachable endpoint would hold one of them. startup() waits
    // on that download, so on ses it would also be waiting for one of those four threads to come free.
    private final ExecutorService executorService;
    // Guards syncFuture, resyncPending and startupComplete. Those are plain fields because every read and every
    // write of them happens under this monitor.
    private final Object scheduleSyncFutureLockObject = new Object();
    // A configuration change arrived before the component was serving. Coalescing: several collapse into one pass.
    private boolean resyncPending = false;
    // Set before RUNNING is reported, because reportState only enqueues: gating on getState() would drop a
    // configuration change arriving in the gap between the report and the state actually changing.
    private boolean startupComplete = false;

    private final ChildChanged handleConfigurationChangeLambda = (whatHappened, node) -> {
        if (whatHappened == WhatHappened.timestampUpdated || whatHappened == WhatHappened.interiorAdded) {
            return;
        }
        if (whatHappened == WhatHappened.initialized || node == null) {
            // component startup handles this config state
            return;
        }
        if (SECRETS_TOPIC.equals(node.getName()) || PERIODIC_REFRESH_INTERVAL_MIN.equals(node.getName())) {
            restartCloudSync();
        }
        if (CLOUD_REQUEST_QUEUE_SIZE_TOPIC.equals(node.getName())) {
            requestReinstall();
        }
    };
    @Inject
    SecretManagerIPCAgent secretManagerIPCAgent;
    @Inject
    private GreengrassCoreIPCService greengrassCoreIPCService;

    /**
     * Constructor for SecretManagerService Service.
     *
     * @param topics               root Configuration topic for this service
     * @param secretManager        secret manager which manages secrets
     * @param authorizationHandler authorization handler
     * @param ses                  scheduled executor service the periodic cloud sync ticks on
     * @param executorService      executor service a one-shot cloud sync runs on
     */
    @Inject
    public SecretManagerService(Topics topics, SecretManager secretManager, AuthorizationHandler authorizationHandler,
                                ScheduledExecutorService ses, ExecutorService executorService) {
        super(topics);
        this.secretManager = secretManager;
        this.authorizationHandler = authorizationHandler;
        this.ses = ses;
        this.executorService = executorService;
    }

    @Override
    protected void install() throws InterruptedException {
        super.install();
        this.config.lookupTopics(CONFIGURATION_CONFIG_KEY).subscribe(this.handleConfigurationChangeLambda);
        // Re-initialize the cloud thread pool for ipc async request processing
        secretManagerIPCAgent.setCloudCallThreadPool(config);
    }

    private void cancelCloudSync(boolean interrupt) {
        synchronized (scheduleSyncFutureLockObject) {
            if (syncFuture != null) {
                syncFuture.cancel(interrupt);
                syncFuture = null;
            }
        }
    }

    private void restartCloudSync() {
        synchronized (scheduleSyncFutureLockObject) {
            if (!startupComplete) {
                resyncPending = true;
                return;
            }
            // Nothing waits on a restart, only on startup
            startCloudSync();
        }
    }

    /**
     * Start syncing secrets from cloud, using the currently configured refresh interval. An interval of zero or less
     * means a single sync; anything else schedules a periodic one.
     *
     * @return a latch released once this sync's first pass has finished, whether or not it succeeded
     */
    private CountDownLatch startCloudSync() {
        synchronized (scheduleSyncFutureLockObject) {
            long refreshIntervalSeconds = (long) (Coerce.toDouble(
                    this.config.lookupTopics(CONFIGURATION_CONFIG_KEY).findOrDefault(0, PERIODIC_REFRESH_INTERVAL_MIN))
                    * 60);
            /*
             * syncFuture is assigned below, so anything already there would become unreferenced and could never be
             * cancelled again. A periodic schedule orphaned that way keeps ticking for the life of the JVM.
             */
            cancelCloudSync(false);
            CountDownLatch startupSyncLatch = new CountDownLatch(1);
            Runnable syncSecrets = () -> {
                try {
                    secretManager.syncFromCloud();
                } catch (RuntimeException e) {
                    if (Thread.currentThread().isInterrupted()) {
                        logger.atDebug().cause(e).log("Interrupted while syncing secrets from cloud");
                        return;
                    }
                    logger.atError().cause(e).log("Unable to sync configured secrets from cloud");
                } finally {
                    // In a finally, so an interrupted or throwing pass does not leave startup() waiting. A task
                    // cancelled before it starts never runs this: there, Nucleus interrupts the lifecycle thread.
                    startupSyncLatch.countDown();
                }
            };

            try {
                if (refreshIntervalSeconds <= 0) {
                    // A one-shot needs a thread, not a schedule
                    syncFuture = executorService.submit(syncSecrets);
                } else {
                    syncFuture = ses.scheduleAtFixedRate(syncSecrets, 0, refreshIntervalSeconds, TimeUnit.SECONDS);
                }
            } catch (RejectedExecutionException e) {
                // The task will never run, so release the latch here rather than leave startup() waiting
                startupSyncLatch.countDown();
                logger.atError().cause(e).log("Unable to start the cloud sync");
            }
            return startupSyncLatch;
        }
    }

    @Override
    protected void shutdown() {
        logger.atDebug().log("Shutting down secrets manager");
        synchronized (scheduleSyncFutureLockObject) {
            // A stopped component defers configuration changes rather than acting on them
            startupComplete = false;
            cancelCloudSync(true);
        }
        logger.atDebug().log("Done shutting down secrets manager");
    }

    @Override
    public void postInject() {
        super.postInject();
        try {
            authorizationHandler.registerComponent(this.getName(),
                    new HashSet<>(Collections.singletonList(GET_SECRET_VALUE)));
        } catch (AuthorizationException e) {
            logger.atError("initialize-secret-authorization-error", e)
                    .log("Failed to initialize the secret service with the Authorization module.");
        }

        greengrassCoreIPCService.setGetSecretValueHandler(
                context -> secretManagerIPCAgent.getSecretValueOperationHandler(context));
        logger.atInfo("ipc-register-request-handler").log();
    }

    @Override
    public void startup() throws InterruptedException {
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(initialSyncTimeoutSeconds);
        synchronized (scheduleSyncFutureLockObject) {
            startupComplete = false;
            // A change that arrived while the component was not serving needs no deferred resync: the sync below
            // reads the configuration fresh, so draining it later would only repeat this pass.
            resyncPending = false;
        }
        try {
            secretManager.reloadCache();
        } catch (NoSecretFoundException e) {
            // Ignore. This means we started with empty configuration
            logger.atDebug().setEventType("secret-manager-startup").log("No secrets configured");
        } catch (SecretManagerException e) {
            // An unreadable or corrupt local store is not fatal: start anyway and serve what the sync downloads
            logger.atWarn().setEventType("secret-manager-startup").log("Unable to reload secrets from cache "
                    + "during startup");
        }
        /*
         * startup() is the only hook that runs on an install, a reinstall and a plain restart alike, so this is
         * what attempts the configured download at least once per start. It is an attempt, not a guarantee: a pass
         * in which every download failed finishes like a successful one. The reload above runs first because it
         * clears the cache, so running it afterwards could drop a freshly downloaded secret.
         */
        CountDownLatch startupSyncLatch = startCloudSync();
        logger.atDebug().log("Started downloading configured secrets");
        // Awaited outside scheduleSyncFutureLockObject, so the configuration watcher cannot park the kernel's
        // serialized listener thread behind it. The reload above shares the bound, hence the deadline.
        if (!startupSyncLatch.await(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)) {
            logger.atWarn().kv("timeoutSeconds", initialSyncTimeoutSeconds)
                    .log("The initial secret download did not finish within the budget, continuing in the "
                            + "background");
        }
        boolean resync;
        synchronized (scheduleSyncFutureLockObject) {
            /*
             * Checked under the monitor so a stop cannot land between the check and the write. Nucleus sets
             * STOPPING before it calls shutdown(), and shutdown() can run alongside an in-progress startup(), so
             * either this sees STOPPING and leaves the flag alone, or shutdown() takes the monitor afterwards and
             * clears it. Read outside the monitor, this could mark a stopped component as serving.
             */
            if (!State.STARTING.equals(getState())) {
                logger.atDebug().log("No longer starting, not reporting RUNNING");
                return;
            }
            startupComplete = true;
            resync = resyncPending;
            resyncPending = false;
        }
        reportState(State.RUNNING);
        if (resync) {
            restartCloudSync();
        }
    }

    /**
     * Handles secret API calls from lambda-manager for v1 style lambdas.
     * @param serviceName  Lambda component name requesting the secret.
     * @param request      v1 style get secret request
     * @return v1 style secret or error serialized as JSON bytes. If a serialization error occurs, null is returned.
     */
    // Note: Do not rename/move this method around as it is used via reflection from the lambda-manager.
    public byte[] getSecret(String serviceName, byte[] request) {
        logger.atInfo().event("secret-access")
                .kv("Principal", serviceName)
                .kv("secret", new String(request))
                .log("requested secret");

        int status;
        String message;

        try {
            com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest getSecretValueRequest =
                    OBJECT_MAPPER.readValue(request,
                            com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.class);
            secretManagerIPCAgent.validateSecretIdAndDoAuthorization(GET_SECRET_VALUE,
                    serviceName,
                    getSecretValueRequest.getSecretId());
            GetSecretValueResult response = secretManager.getSecret(getSecretValueRequest);
            try {
                return OBJECT_MAPPER.writeValueAsBytes(response);
            } catch (JsonProcessingException e) {
                // not logging exception in case it outputs secret value
                logger.atError().event("secret-access")
                        .kv("Principal", serviceName).kv("secret", new String(request))
                        .log("Error serializing secret");
                return null;
            }
        } catch (IOException e) {
            status = 400;
            message = "Unable to parse request";
        } catch (AuthorizationException t) {
            status = 403;
            message = t.getMessage();
        } catch (GetSecretException t) {
            status = t.getStatus();
            message = t.getMessage();
        } catch (Throwable t) {
            status = 500;
            message = t.getMessage();
            logger.atError().event("secret-access").setCause(t)
                    .kv("Principal", serviceName).kv("secret", new String(request))
                    .log("Error getting secret");
        }

        try {
            return OBJECT_MAPPER.writeValueAsBytes(GetSecretValueError.builder().status(status).message(message)
                    .build());
        } catch (JsonProcessingException e) {
            logger.atError().event("secret-access").setCause(e)
                    .kv("Principal", serviceName)
                    .kv("secret", new String(request))
                    .kv("status", status)
                    .kv("message", message)
                    .log("Error serializing error response");
            return null;
        }
    }
}
