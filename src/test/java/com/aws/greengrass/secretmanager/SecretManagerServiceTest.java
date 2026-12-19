/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.aws.greengrass.secretmanager;

import com.aws.greengrass.authorization.AuthorizationHandler;
import com.aws.greengrass.authorization.Permission;
import com.aws.greengrass.authorization.exceptions.AuthorizationException;
import com.aws.greengrass.dependency.Context;
import com.aws.greengrass.dependency.State;
import com.aws.greengrass.lifecyclemanager.GreengrassService;
import com.aws.greengrass.lifecyclemanager.Kernel;
import com.aws.greengrass.secretmanager.exception.SecretCryptoException;
import com.aws.greengrass.secretmanager.exception.SecretManagerException;
import com.aws.greengrass.secretmanager.exception.v1.GetSecretException;
import com.aws.greengrass.testcommons.testutilities.GGExtension;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static com.aws.greengrass.componentmanager.KernelConfigResolver.CONFIGURATION_CONFIG_KEY;
import static com.aws.greengrass.secretmanager.SecretManagerService.CLOUD_REQUEST_QUEUE_SIZE_TOPIC;
import static com.aws.greengrass.secretmanager.SecretManagerService.PERFORMANCE_TOPIC;
import static com.aws.greengrass.secretmanager.SecretManagerService.PERIODIC_REFRESH_INTERVAL_MIN;
import static com.aws.greengrass.secretmanager.TestUtil.ignoreErrors;
import static com.aws.greengrass.testcommons.testutilities.ExceptionLogProtector.ignoreExceptionOfType;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.after;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static software.amazon.awssdk.aws.greengrass.GreengrassCoreIPCServiceModel.GET_SECRET_VALUE;

@ExtendWith({MockitoExtension.class, GGExtension.class})
public class SecretManagerServiceTest {
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private final String SECRET_ID = "secret";
    private final String SECRET_NAME = "secretName";
    private final String VERSION_ID = "id";
    private final String VERSION_LABEL = "label";
    private final String CURRENT_LABEL = "AWSCURRENT";
    private Kernel kernel;
    private ScheduledExecutorService sesOverride;

    @TempDir
    Path rootDir;

    @Mock
    SecretManager mockSecretManager;

    @Mock
    AuthorizationHandler mockAuthorizationHandler;

    @Captor
    ArgumentCaptor<String> stringCaptor;

    @Captor
    ArgumentCaptor<Permission> permissionCaptor;

    void startKernelWithConfig(String configFile, State expectedState) throws InterruptedException {
        startKernelWithConfig(configFile, expectedState, (context) -> {
        });
    }

    void startKernelWithConfig(String configFile, State expectedState, Consumer<Context> extraContext)
            throws InterruptedException {
        CountDownLatch secretManagerRunning = new CountDownLatch(1);
        kernel = new Kernel();
        kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                getClass().getResource(configFile).toString());
        kernel.getContext().addGlobalStateChangeListener((GreengrassService service, State was, State newState) -> {
            if (service.getName().equals(SecretManagerService.SECRET_MANAGER_SERVICE_NAME) && service.getState()
                    .equals(expectedState)) {
                secretManagerRunning.countDown();
            }
        });
        kernel.getContext().put(SecretManager.class, mockSecretManager);
        kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
        extraContext.accept(kernel.getContext());
        kernel.launch();
        assertTrue(secretManagerRunning.await(10, TimeUnit.SECONDS));
        // Wait for the startup sync before any test stubs this mock. Mockito's stubbing state is per mock, not per
        // thread, so an invocation from the sync thread landing inside a when(...) binds the answer to the wrong
        // method. That surfaces as "Checked exception is invalid for this method".
        verify(mockSecretManager, timeout(10_000).atLeastOnce()).syncFromCloud();
    }

    @AfterEach
    void cleanup() {
        SecretManagerService.initialSyncTimeoutSeconds = SecretManagerService.DEFAULT_INITIAL_SYNC_TIMEOUT_SECONDS;
        kernel.shutdown();
        if (sesOverride != null) {
            // After the kernel, never before: softShutdown schedules each service's stopping timeout on whatever
            // scheduler is in the context, and kernel.shutdown() shuts that scheduler down itself
            sesOverride.shutdownNow();
            sesOverride = null;
        }
    }

    @BeforeEach
    void setup(ExtensionContext context) {
        // Set this property for kernel to scan its own classpath to find plugins
        System.setProperty("aws.greengrass.scanSelfClasspath", "true");
        ignoreErrors(context);
    }

    @Test
    void GIVEN_sync_fails_WHEN_component_starts_THEN_it_still_reports_running(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, RuntimeException.class);

        // A failing download must not hold the component out of RUNNING, and must still release the wait
        doThrow(new RuntimeException("cloud unreachable")).when(mockSecretManager).syncFromCloud();

        startKernelWithConfig("config.yaml", State.RUNNING);
    }

    @Test
    void GIVEN_first_pass_throws_an_error_WHEN_component_starts_THEN_it_does_not_wait_out_the_bound()
            throws Exception {
        // An Error is not caught inside the pass, so only the countDown in the finally releases the wait. Without
        // it, startup() sits out the full bound and startKernelWithConfig's wait for RUNNING expires first.
        doThrow(new Error("sync blew up")).when(mockSecretManager).syncFromCloud();

        assertDoesNotThrow(() -> startKernelWithConfig("config.yaml", State.RUNNING));
    }

    @Test
    void GIVEN_component_stopped_WHEN_config_changes_THEN_the_sync_is_not_restarted() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        GreengrassService service = kernel.locate(SecretManagerService.SECRET_MANAGER_SERVICE_NAME);

        CountDownLatch stopped = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((changed, was, newState) -> {
            if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(changed.getName())
                    && State.FINISHED.equals(newState)) {
                stopped.countDown();
            }
        });
        service.requestStop();
        assertTrue(stopped.await(30, TimeUnit.SECONDS), "component did not stop");

        reset(mockSecretManager);
        service.getConfig().lookup(CONFIGURATION_CONFIG_KEY, PERIODIC_REFRESH_INTERVAL_MIN).withValue(0.05);
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });

        // A stopped component defers the change rather than downloading secrets it is not serving
        verify(mockSecretManager, after(2000).never()).syncFromCloud();
    }

    @Test
    void GIVEN_local_store_unreadable_WHEN_component_starts_THEN_it_runs_and_still_downloads(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);

        // Any SecretManagerException behaves alike
        SecretManagerException ex = new SecretManagerException(new SecretCryptoException("Bad"));
        doThrow(ex).when(mockSecretManager).reloadCache();

        // Unreadable store must not block start
        startKernelWithConfig("config.yaml", State.RUNNING);
        // Download still happens, off the lifecycle thread
        verify(mockSecretManager, timeout(30_000)).syncFromCloud();
    }

    @Test
    void GIVEN_component_starts_WHEN_startup_runs_THEN_the_cache_is_reloaded_before_the_download() throws Exception {
        /*
         * The reload is what fills nameToArnMap from disk, so a secret configured by partial arn resolves by name
         * after an offline reboot. It has to run before the download, because it clears the cache and the other
         * order could drop a freshly downloaded secret. Asserted by parking the reload rather than with InOrder:
         * the download runs on another thread, so mock call order alone would not pin the submission point.
         */
        CountDownLatch reloadStarted = new CountDownLatch(1);
        CountDownLatch releaseReload = new CountDownLatch(1);
        doAnswer((invocation) -> {
            reloadStarted.countDown();
            releaseReload.await(1, TimeUnit.MINUTES);
            return null;
        }).when(mockSecretManager).reloadCache();

        try {
            kernel = new Kernel();
            kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                    getClass().getResource("config.yaml").toString());
            kernel.getContext().put(SecretManager.class, mockSecretManager);
            kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
            kernel.launch();

            assertTrue(reloadStarted.await(30, TimeUnit.SECONDS), "the reload never started");
            verify(mockSecretManager, after(2000).never()).syncFromCloud();
        } finally {
            releaseReload.countDown();
        }
        verify(mockSecretManager, timeout(30_000)).syncFromCloud();
    }

    @Test
    void GIVEN_first_pass_never_finishes_WHEN_the_bound_expires_THEN_it_still_reports_running() throws Exception {
        // Shortened so the test does not sit out the production bound. Nothing ever releases this pass, so RUNNING
        // can only arrive by the bound expiring.
        SecretManagerService.initialSyncTimeoutSeconds = 2;
        CountDownLatch passStarted = new CountDownLatch(1);
        doAnswer((invocation) -> {
            passStarted.countDown();
            new CountDownLatch(1).await(1, TimeUnit.MINUTES);
            return null;
        }).when(mockSecretManager).syncFromCloud();

        CountDownLatch running = new CountDownLatch(1);
        kernel = new Kernel();
        kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                getClass().getResource("config.yaml").toString());
        kernel.getContext().addGlobalStateChangeListener((service, was, newState) -> {
            if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(service.getName())
                    && State.RUNNING.equals(newState)) {
                running.countDown();
            }
        });
        kernel.getContext().put(SecretManager.class, mockSecretManager);
        kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
        kernel.launch();

        assertTrue(passStarted.await(30, TimeUnit.SECONDS), "the first pass never started");
        // Without the bound the lifecycle thread parks until the kernel's startup timeout errors the component,
        // and every HARD depender waits behind it instead of starting on a stale secret
        assertTrue(running.await(30, TimeUnit.SECONDS), "did not report RUNNING after the bound expired");
    }

    @Test
    void GIVEN_stop_requested_WHILE_starting_THEN_it_does_not_report_running() throws Exception {
        CountDownLatch passStarted = new CountDownLatch(1);
        doAnswer((invocation) -> {
            passStarted.countDown();
            // Interrupted by shutdown's cancel, which releases the latch and lets startup() run on in STOPPING
            new CountDownLatch(1).await(1, TimeUnit.MINUTES);
            return null;
        }).when(mockSecretManager).syncFromCloud();

        CountDownLatch running = new CountDownLatch(1);
        kernel = new Kernel();
        kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                getClass().getResource("config.yaml").toString());
        kernel.getContext().addGlobalStateChangeListener((service, was, newState) -> {
            if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(service.getName())
                    && State.RUNNING.equals(newState)) {
                running.countDown();
            }
        });
        kernel.getContext().put(SecretManager.class, mockSecretManager);
        kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
        kernel.launch();
        assertTrue(passStarted.await(30, TimeUnit.SECONDS), "the first pass never started");

        GreengrassService service = kernel.locate(SecretManagerService.SECRET_MANAGER_SERVICE_NAME);
        CountDownLatch stopped = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((changed, was, newState) -> {
            if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(changed.getName())
                    && State.FINISHED.equals(newState)) {
                stopped.countDown();
            }
        });
        service.requestStop();
        assertTrue(stopped.await(30, TimeUnit.SECONDS), "component did not stop");
        assertFalse(running.await(1, TimeUnit.SECONDS), "reported RUNNING after a stop was requested");

        reset(mockSecretManager);
        service.getConfig().lookup(CONFIGURATION_CONFIG_KEY, PERIODIC_REFRESH_INTERVAL_MIN).withValue(0.05);
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });

        /*
         * The real consequence of the check: a stop that lands while startup() is waiting must not leave the
         * component marked as serving, or a later configuration change downloads secrets for a stopped component.
         * Lifecycle rejects a RUNNING report from STOPPING on its own, so the deferral is what observes the flag.
         */
        verify(mockSecretManager, after(2000).never()).syncFromCloud();
    }

    @Test
    void GIVEN_config_changed_while_stopped_WHEN_restarted_THEN_the_start_syncs_once() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        GreengrassService service = kernel.locate(SecretManagerService.SECRET_MANAGER_SERVICE_NAME);

        CountDownLatch stopped = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((changed, was, newState) -> {
            if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(changed.getName())
                    && State.FINISHED.equals(newState)) {
                stopped.countDown();
            }
        });
        service.requestStop();
        assertTrue(stopped.await(30, TimeUnit.SECONDS), "component did not stop");

        // A long interval, so the restart's own pass is the only one the schedule produces within the window
        service.getConfig().lookup(CONFIGURATION_CONFIG_KEY, PERIODIC_REFRESH_INTERVAL_MIN).withValue(60);
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        reset(mockSecretManager);
        service.requestStart();

        /*
         * The change arrived while stopped, and the restart's own sync reads the configuration fresh, so it is
         * already incorporated. Carrying the deferral across the stop would cancel that pass and download every
         * configured secret a second time for no new information.
         */
        verify(mockSecretManager, after(5000).times(1)).syncFromCloud();
    }

    @Test
    void GIVEN_one_shot_sync_WHEN_component_starts_THEN_no_scheduler_thread_is_used() throws Exception {
        /*
         * ses is the kernel's four shared threads, also used by every service's lifecycle timeout watchdog, so a
         * download that can block on an unreachable endpoint must not occupy one of them. startup() waits on that
         * download, so on ses it would also be waiting for one of those four threads to come free.
         * cleanup() disposes of the override, because the kernel keeps using it while services stop.
         */
        sesOverride = spy(Executors.newScheduledThreadPool(4));
        // config.yaml leaves periodicRefreshIntervalMin unset, which is the one-shot path
        startKernelWithConfig("config.yaml", State.RUNNING,
                (context) -> context.put(ScheduledExecutorService.class, sesOverride));
        verify(sesOverride, never()).submit(any(Runnable.class));
    }

    @Test
    void GIVEN_first_pass_blocked_WHEN_component_starts_THEN_running_waits_for_it() throws Exception {
        CountDownLatch passStarted = new CountDownLatch(1);
        CountDownLatch releasePass = new CountDownLatch(1);
        doAnswer((invocation) -> {
            passStarted.countDown();
            releasePass.await(1, TimeUnit.MINUTES);
            return null;
        }).when(mockSecretManager).syncFromCloud();

        CountDownLatch running = new CountDownLatch(1);
        try {
            // Not startKernelWithConfig: this test needs to observe that RUNNING has not arrived yet
            kernel = new Kernel();
            kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                    getClass().getResource("config.yaml").toString());
            kernel.getContext().addGlobalStateChangeListener((service, was, newState) -> {
                if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(service.getName())
                        && State.RUNNING.equals(newState)) {
                    running.countDown();
                }
            });
            kernel.getContext().put(SecretManager.class, mockSecretManager);
            kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
            kernel.launch();

            assertTrue(passStarted.await(30, TimeUnit.SECONDS), "the first pass never started");
            // The ordering this change exists for: a HARD depender gates on RUNNING, so RUNNING must not arrive
            // until the download has had its turn
            assertFalse(running.await(5, TimeUnit.SECONDS), "reported RUNNING before the first pass finished");
        } finally {
            releasePass.countDown();
        }
        assertTrue(running.await(30, TimeUnit.SECONDS), "did not report RUNNING once the first pass finished");
    }

    @Test
    void GIVEN_config_changes_while_starting_WHEN_running_THEN_the_change_is_applied() throws Exception {
        CountDownLatch syncStarted = new CountDownLatch(1);
        CountDownLatch releaseSync = new CountDownLatch(1);
        doAnswer((invocation) -> {
            syncStarted.countDown();
            releaseSync.await(1, TimeUnit.MINUTES);
            return null;
        }).when(mockSecretManager).syncFromCloud();

        CountDownLatch running = new CountDownLatch(1);
        try {
            kernel = new Kernel();
            kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                    getClass().getResource("config.yaml").toString());
            kernel.getContext().addGlobalStateChangeListener((service, was, newState) -> {
                if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(service.getName())
                        && State.RUNNING.equals(newState)) {
                    running.countDown();
                }
            });
            kernel.getContext().put(SecretManager.class, mockSecretManager);
            kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
            kernel.launch();

            assertTrue(syncStarted.await(30, TimeUnit.SECONDS), "the initial sync never started");
            // Arrives while startup() is still waiting, so the watcher defers it rather than restarting the sync
            kernel.getContext().get(SecretManagerService.class).getConfig()
                    .lookup(CONFIGURATION_CONFIG_KEY, PERIODIC_REFRESH_INTERVAL_MIN).withValue(0.05);
            kernel.getContext().runOnPublishQueueAndWait(() -> {
            });
        } finally {
            releaseSync.countDown();
        }

        assertTrue(running.await(30, TimeUnit.SECONDS), "did not report RUNNING once the first pass finished");
        // Dropped rather than deferred, the configured secret would not be downloaded until the next start
        verify(mockSecretManager, timeout(30_000).atLeast(2)).syncFromCloud();
    }

    private com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult convertSecret(byte[] bytes)
            throws IOException {
        return OBJECT_MAPPER.readValue(bytes, com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult.class);
    }

    @Test
    void GIVEN_secret_service_WHEN_v1_get_called_THEN_correct_response_returned() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        final String secretValue = "secretValue";
        final String serviceName = "mockService";
        final Date currentTime = Date.from(Instant.now());
        com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult expectedResponse =
                com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult.builder().secretString(secretValue)
                        .arn(SECRET_ID).name(SECRET_NAME).versionId(VERSION_ID)
                        .versionStages(Arrays.asList(new String[]{CURRENT_LABEL, VERSION_LABEL}))
                        .createdDate(currentTime).build();

        when(mockSecretManager.getSecret(
                any(com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.class))).thenReturn(
                expectedResponse);
        when(mockSecretManager.validateSecretId(SECRET_ID)).thenReturn(SECRET_ID);
        when(mockAuthorizationHandler.isAuthorized(stringCaptor.capture(), permissionCaptor.capture())).thenReturn(
                true);

        String requestString = String.format("{\"SecretId\": \"%s\", \"VersionId\": \"%s\"}", SECRET_ID, VERSION_ID);
        byte[] getSecretResponse =
                kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, requestString.getBytes());

        com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult actualResponse =
                convertSecret(getSecretResponse);

        assertEquals(SECRET_ID, actualResponse.getArn());
        assertEquals(SECRET_NAME, actualResponse.getName());
        assertEquals(VERSION_ID, actualResponse.getVersionId());
        assertEquals(secretValue, actualResponse.getSecretString());
        assertThat(actualResponse.getVersionStages(), hasItem(CURRENT_LABEL));
        assertThat(actualResponse.getVersionStages(), hasItem(VERSION_LABEL));
        assertEquals(currentTime, actualResponse.getCreatedDate());
        assertEquals(SecretManagerService.SECRET_MANAGER_SERVICE_NAME, stringCaptor.getValue());
        assertEquals(GET_SECRET_VALUE, permissionCaptor.getValue().getOperation());
        assertEquals(serviceName, permissionCaptor.getValue().getPrincipal());
        assertEquals(SECRET_ID, permissionCaptor.getValue().getResource());
        verify(mockAuthorizationHandler, atLeastOnce()).registerComponent(
                SecretManagerService.SECRET_MANAGER_SERVICE_NAME, new HashSet<>(Arrays.asList(GET_SECRET_VALUE)));

        // Now request with secret name that maps to the arn
        when(mockSecretManager.validateSecretId(SECRET_NAME)).thenReturn(SECRET_ID);
        String newRequestString =
                String.format("{\"SecretId\": \"%s\", \"VersionId\": \"%s\"}", SECRET_NAME, VERSION_ID);

        getSecretResponse =
                kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, newRequestString.getBytes());

        com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult newActualResponse =
                convertSecret(getSecretResponse);
        assertEquals(actualResponse, newActualResponse);
    }

    private com.aws.greengrass.secretmanager.model.v1.GetSecretValueError convertError(byte[] bytes)
            throws IOException {
        return OBJECT_MAPPER.readValue(bytes, com.aws.greengrass.secretmanager.model.v1.GetSecretValueError.class);
    }

    @Test
    void GIVEN_secret_service_WHEN_v1_get_called_and_errors_THEN_correct_response_returned(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, RuntimeException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        final String serviceName = "mockService";

        when(mockSecretManager.getSecret(
                any(com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.class))).thenThrow(
                new GetSecretException(400, "getSecret Error"));
        when(mockAuthorizationHandler.isAuthorized(any(), any())).thenReturn(true);

        com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest request =
                com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_ID)
                        .versionId(VERSION_ID).build();
        byte[] byteRequest = OBJECT_MAPPER.writeValueAsBytes(request);
        byte[] getSecretResponse =
                kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, byteRequest);

        com.aws.greengrass.secretmanager.model.v1.GetSecretValueError parsedResponse = convertError(getSecretResponse);
        assertEquals(400, parsedResponse.getStatus());
        assertEquals("getSecret Error", parsedResponse.getMessage());

        // Now passing bogus request
        getSecretResponse =
                kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, "Hello".getBytes());

        parsedResponse = convertError(getSecretResponse);

        assertEquals(400, parsedResponse.getStatus());
        assertEquals("Unable to parse request", parsedResponse.getMessage());

        // now let the auth fail
        when(mockAuthorizationHandler.isAuthorized(any(), any())).thenThrow(new AuthorizationException("Auth error"));
        getSecretResponse = kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, byteRequest);
        parsedResponse = convertError(getSecretResponse);

        assertEquals(403, parsedResponse.getStatus());
        assertEquals("Auth error", parsedResponse.getMessage());

        //Case for generic errors
        reset(mockAuthorizationHandler);
        when(mockAuthorizationHandler.isAuthorized(any(), any())).thenReturn(true);
        when(mockSecretManager.getSecret(
                any(com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.class))).thenThrow(
                new RuntimeException("Generic Error"));
        getSecretResponse = kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, byteRequest);
        parsedResponse = convertError(getSecretResponse);

        assertEquals(500, parsedResponse.getStatus());
        assertEquals("Generic Error", parsedResponse.getMessage());

        // Now invalid secretId
        reset(mockSecretManager);
        when(mockSecretManager.validateSecretId(SECRET_ID)).thenThrow(new GetSecretException(400, "getSecret Error"));
        getSecretResponse = kernel.getContext().get(SecretManagerService.class).getSecret(serviceName, byteRequest);
        parsedResponse = convertError(getSecretResponse);

        assertEquals(400, parsedResponse.getStatus());
        assertEquals("getSecret Error", parsedResponse.getMessage());
    }

    @Test
    void GIVEN_cloud_sync_blocked_WHEN_component_stops_THEN_the_in_flight_sync_is_interrupted() throws Exception {
        CountDownLatch syncStarted = new CountDownLatch(1);
        CountDownLatch releaseSync = new CountDownLatch(1);
        CountDownLatch syncInterrupted = new CountDownLatch(1);
        doAnswer((invocation) -> {
            syncStarted.countDown();
            try {
                releaseSync.await(1, TimeUnit.MINUTES);
            } catch (InterruptedException e) {
                syncInterrupted.countDown();
                Thread.currentThread().interrupt();
            }
            return null;
        }).when(mockSecretManager).syncFromCloud();

        try {
            // Not startKernelWithConfig: startup() now waits for this pass, so RUNNING only arrives at the bound
            kernel = new Kernel();
            kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                    getClass().getResource("config.yaml").toString());
            kernel.getContext().put(SecretManager.class, mockSecretManager);
            kernel.getContext().put(AuthorizationHandler.class, mockAuthorizationHandler);
            kernel.launch();

            assertTrue(syncStarted.await(30, TimeUnit.SECONDS), "the initial sync never started");
            kernel.getContext().get(SecretManagerService.class).requestRestart();

            // shutdown() cancels with interrupt, so a download in flight while startup() waits is abandoned
            // rather than left running
            assertTrue(syncInterrupted.await(30, TimeUnit.SECONDS), "in-flight sync was not interrupted");
        } finally {
            releaseSync.countDown();
        }
    }

    @Test
    void GIVEN_running_component_WHEN_cloud_request_queue_size_changes_THEN_it_reinstalls_and_syncs_again()
            throws Exception {
        // This config already carries performance.cloudRequestQueueSize, so the write below changes an existing
        // value instead of creating the node, which would fire the watcher twice
        startKernelWithConfig("config_small_queue_size.yaml", State.RUNNING);
        SecretManagerService service = kernel.getContext().get(SecretManagerService.class);

        CountDownLatch runningAgain = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((changed, was, newState) -> {
            if (SecretManagerService.SECRET_MANAGER_SERVICE_NAME.equals(changed.getName())
                    && State.STARTING.equals(was) && State.RUNNING.equals(newState)) {
                runningAgain.countDown();
            }
        });

        service.getConfig().lookup(CONFIGURATION_CONFIG_KEY, PERFORMANCE_TOPIC, CLOUD_REQUEST_QUEUE_SIZE_TOPIC)
                .withValue(5);

        assertTrue(runningAgain.await(30, TimeUnit.SECONDS), "component did not return to RUNNING after reinstall");
        // install() re-subscribes the same watcher, which the config tree does not re-invoke, so the download has to
        // come from startup(). Otherwise the component never syncs again after a queue size change. Not an exact
        // count: one configuration write can drive more than one reinstall.
        verify(mockSecretManager, timeout(30_000).atLeast(2)).syncFromCloud();
    }

    @Test
    void GIVEN_running_component_WHEN_refresh_interval_changes_THEN_cloud_sync_restarts() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        kernel.getContext().get(SecretManagerService.class).getConfig()
                .lookup(CONFIGURATION_CONFIG_KEY, PERIODIC_REFRESH_INTERVAL_MIN).withValue(0.05);
        // The watcher restarts the sync while the component is RUNNING, so a second download follows
        verify(mockSecretManager, timeout(30_000).atLeast(2)).syncFromCloud();
    }

    @Test
    void GIVEN_periodic_sync_WHEN_a_tick_throws_THEN_later_ticks_still_run(ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, RuntimeException.class);
        // scheduleAtFixedRate drops the schedule permanently if a tick throws, so the failure has to be caught
        doThrow(new RuntimeException("sync failed")).doNothing().when(mockSecretManager).syncFromCloud();
        startKernelWithConfig("config_refresh.yaml", State.RUNNING);
        verify(mockSecretManager, timeout(60_000).atLeast(2)).syncFromCloud();
    }
}
