/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.aws.greengrass.secretmanager;

import com.aws.greengrass.dependency.State;
import com.aws.greengrass.deployment.DeviceConfiguration;
import com.aws.greengrass.integrationtests.BaseITCase;
import com.aws.greengrass.integrationtests.ipc.IPCTestUtils;
import com.aws.greengrass.lifecyclemanager.GreengrassService;
import com.aws.greengrass.lifecyclemanager.Kernel;
import com.aws.greengrass.secretmanager.exception.SecretCryptoException;
import com.aws.greengrass.secretmanager.exception.SecretManagerException;
import com.aws.greengrass.secretmanager.exception.v1.GetSecretException;
import com.aws.greengrass.secretmanager.model.AWSSecretResponse;
import com.aws.greengrass.secretmanager.store.FileSecretStore;
import com.aws.greengrass.security.SecurityService;
import com.aws.greengrass.security.exceptions.KeyLoadingException;
import com.aws.greengrass.testcommons.testutilities.GGExtension;
import com.aws.greengrass.util.EncryptionUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import software.amazon.awssdk.aws.greengrass.GreengrassCoreIPCClientV2;
import software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse;
import software.amazon.awssdk.aws.greengrass.model.ResourceNotFoundError;
import software.amazon.awssdk.aws.greengrass.model.ServiceError;
import software.amazon.awssdk.aws.greengrass.model.UnauthorizedError;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.aws.greengrass.deployment.DeviceConfiguration.DEVICE_PARAM_PRIVATE_KEY_PATH;
import static com.aws.greengrass.deployment.DeviceConfiguration.SYSTEM_NAMESPACE_KEY;
import static com.aws.greengrass.secretmanager.TestUtil.ignoreErrors;
import static com.aws.greengrass.testcommons.testutilities.ExceptionLogProtector.ignoreExceptionOfType;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

@ExtendWith({MockitoExtension.class, GGExtension.class})
public class SecretManagerServiceIntegTest extends BaseITCase {
    private final String VERSION_ID = "id";
    private final String CURRENT_LABEL = "AWSCURRENT";
    private Kernel kernel;
    private final SecurityService mockSecurityService = spy(new SecurityService(mock(DeviceConfiguration.class)));

    @TempDir
    Path rootDir;

    @Mock
    AWSSecretClient secretClient;

    void startKernelWithConfig(String configFile, State expectedState) throws Exception {
        URI privateKey = getClass().getResource("privateKey.pem").toURI();
        URI certUri = getClass().getResource("cert.pem").toURI();
        lenient().doReturn(privateKey).when(mockSecurityService).getDeviceIdentityPrivateKeyURI();
        lenient().doReturn(certUri).when(mockSecurityService).getDeviceIdentityCertificateURI();
        lenient().doReturn(EncryptionUtils.loadPrivateKeyPair(Paths.get(privateKey))).when(mockSecurityService).getKeyPair(privateKey, certUri);
        mockSecretResponse();
        kernel = new Kernel();
        kernel.parseArgs("-r", rootDir.toAbsolutePath().toString(), "-i",
                getClass().getResource(configFile).toString());

        CountDownLatch secretManagerRunning = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((GreengrassService service, State was, State newState) -> {
            if (service.getName().equals(SecretManagerService.SECRET_MANAGER_SERVICE_NAME) && service.getState()
                    .equals(expectedState)) {
                secretManagerRunning.countDown();
            }
        });
        kernel.getContext().put(AWSSecretClient.class, secretClient);
        kernel.getContext().put(SecurityService.class, mockSecurityService);
        kernel.launch();

        assertTrue(secretManagerRunning.await(10, TimeUnit.SECONDS));
    }

    private void mockSecretResponse() throws SecretManagerException, IOException {
        String secretArn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        String secretName = "Secret1";
        lenient().doReturn(software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                .name(secretName).arn(secretArn).secretString("secretValue").versionId(VERSION_ID)
                .versionStages(CURRENT_LABEL)
                .createdDate(Instant.now().minusSeconds(1000000)).build())
                .when(secretClient).getSecret(GetSecretValueRequest.builder().secretId(secretArn).versionStage(CURRENT_LABEL).build());

        lenient().doReturn(software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                .name(secretName).arn(secretArn).secretString("secretValue2").versionId("id2")
                .versionStages("new").createdDate(Instant.now().minusSeconds(1000000)).build())
                .when(secretClient).getSecret(GetSecretValueRequest.builder().secretId(secretArn).versionStage("new").build());

        lenient().doReturn(
                software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder().name("partialarn")
                        .arn("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn" + "-43lYMk")
                        .secretString("secretValue").versionId("partialarnid").versionStages(CURRENT_LABEL)
                        .createdDate(Instant.now().minusSeconds(1000000)).build()).when(secretClient).getSecret(
                GetSecretValueRequest.builder()
                        .secretId("arn:aws:secretsmanager:us" + "-east-1:999936977227:secret:partialarn")
                        .versionStage(CURRENT_LABEL).build());
    }

    @AfterEach
    void clean() {
        kernel.shutdown();
    }

    @BeforeEach
    void setup(ExtensionContext context) {
        // Set this property for kernel to scan its own classpath to find plugins
        System.setProperty("aws.greengrass.scanSelfClasspath", "true");
        ignoreErrors(context);
    }

    @Test
    void GIVEN_secret_service_WHEN_started_with_bad_parameter_config_THEN_starts_successfully(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, IllegalArgumentException.class);
        startKernelWithConfig("badConfig.yaml", State.RUNNING);
    }

    @Test
    void GIVEN_secret_service_WHEN_started_without_secrets_THEN_starts_successfully()
            throws Exception {
        startKernelWithConfig("emptyParameterConfig.yaml", State.RUNNING);
    }

    @Test
    void GIVEN_secret_service_WHEN_started_without_secret_entry_THEN_starts_successfully()
            throws Exception {
        startKernelWithConfig("emptySecretConfig.yaml", State.RUNNING);
    }

    @Test
    void GIVEN_secret_service_WHEN_request_invalid_THEN_correct_response_returned(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, GetSecretException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        final String serviceName = "ComponentRequestingSecrets";

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest req =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        req.setSecretId("");
        req.setVersionId(VERSION_ID);
        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, serviceName);
        assertThrows(ServiceError.class, () -> clientV2.getSecretValue(req));
        ServiceError e = assertThrows(ServiceError.class, () -> clientV2.getSecretValue(req));
        assertThat(e.getMessage(), containsString("SecretId absent in the request"));
    }


    @Test
    void GIVEN_secret_service_And_device_config_changes_throw_ex_When_ipc_handler_called_THEN_return_from_cache
            () throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        // Let the startup sync finish first
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(GetSecretValueRequest.builder()
                .secretId("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn")
                .versionStage(CURRENT_LABEL).build());
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        lenient().doThrow(KeyLoadingException.class).when(mockSecurityService).getKeyPair(any(),
                any());
        kernel.getConfig().lookup(SYSTEM_NAMESPACE_KEY, DEVICE_PARAM_PRIVATE_KEY_PATH).withValue("someKey.pem");
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        // Assert that crypter is unavailable
        LocalStoreMap map = kernel.getContext().get(LocalStoreMap.class);
        assertThrows(SecretCryptoException.class, ()->map.getCrypter());
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretExists =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretExists.setSecretId("Secret1");
        secretExists.setVersionId(VERSION_ID);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        GetSecretValueResponse response= clientV2.getSecretValue(secretExists);
        assertEquals("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh", response.getSecretId());
        assertEquals(VERSION_ID, response.getVersionId());
        assertTrue(response.getVersionStage().contains(CURRENT_LABEL));
        assertEquals("secretValue", response.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_secret_service_WHEN_security_service_unavailable_THEN_local_secret_persists_and_cache_updates(ExtensionContext context) throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        ignoreExceptionOfType(context, SecretCryptoException.class);
        ignoreExceptionOfType(context, GetSecretException.class);
        // Cloud fails below, by design
        ignoreExceptionOfType(context, SecretManagerException.class);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretExists =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretExists.setSecretId("Secret1");
        secretExists.setVersionId(VERSION_ID);
        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        // From cache, or fetched on demand
        GetSecretValueResponse response= clientV2.getSecretValue(secretExists);
        assertEquals("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh", response.getSecretId());
        assertEquals(VERSION_ID, response.getVersionId());
        assertTrue(response.getVersionStage().contains(CURRENT_LABEL));
        assertEquals("secretValue", response.getSecretValue().getSecretString());
        SecretManagerService service = kernel.getContext().get(SecretManagerService.class);
        // Keypair loading with ServiceUnavailableException takes 5 minutes to complete. So, fail keypair loading
        // with a non-retryable exception.
        lenient().doThrow(KeyLoadingException.class).when(mockSecurityService).getKeyPair(any(),
                any());
        // Change config, so that crypter is reloaded
        kernel.getConfig().lookup(SYSTEM_NAMESPACE_KEY, DEVICE_PARAM_PRIVATE_KEY_PATH).withValue("someKey.pem");
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        // Assert that crypter is unavailable
        LocalStoreMap map = kernel.getContext().get(LocalStoreMap.class);
        assertThrows(SecretCryptoException.class, ()->map.getCrypter());

        // Sync done, then take cloud away
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(GetSecretValueRequest.builder()
                .secretId("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn")
                .versionStage(CURRENT_LABEL).build());
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        lenient().doThrow(SecretManagerException.class).when(secretClient).getSecret(any());

        // Listener first, or the restart outruns it
        CountDownLatch secretManagerRun = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((GreengrassService services, State was, State newState) -> {
            if (services.getName().equals(SecretManagerService.SECRET_MANAGER_SERVICE_NAME) && services.getState()
                    .equals(State.RUNNING)) {
                secretManagerRun.countDown();
            }
        });
        service.requestRestart();
        assertTrue(secretManagerRun.await(30, TimeUnit.SECONDS), "secret manager did not come back up after restart");

        // Then secrets still exist on disk
        FileSecretStore fs = kernel.getContext().get(FileSecretStore.class);
        AWSSecretResponse res = fs.get("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh",
                CURRENT_LABEL);
        assertEquals("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh",res.getArn());
        // Nowhere left to serve it from
        assertThrows(ResourceNotFoundError.class, ()->clientV2.getSecretValue(secretExists));

        // Make security service available without secret manager restart
        URI privateKey = getClass().getResource("privateKey.pem").toURI();
        lenient().doReturn(EncryptionUtils.loadPrivateKeyPair(Paths.get(privateKey))).when(mockSecurityService).getKeyPair(any(), any());
        res = fs.get("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh",
                CURRENT_LABEL);
        assertEquals("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh",res.getArn());
        response = clientV2.getSecretValue(secretExists);
        // secret is loaded into cache
        assertEquals("secretValue", response.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_old_secret_on_disk_and_rotated_in_cloud_WHEN_read_before_startup_sync_after_restart_THEN_rotated_secret_served(
            ExtensionContext context) throws Exception {
        // Startup decrypt fails while the security service is down, by design
        ignoreExceptionOfType(context, SecretCryptoException.class);
        ignoreExceptionOfType(context, GetSecretException.class);
        ignoreExceptionOfType(context, InterruptedException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest currentLabelRequest =
                GetSecretValueRequest.builder().secretId(arn).versionStage(CURRENT_LABEL).build();
        // GIVEN the startup sync has persisted the current version. partialarn is downloaded after Secret1
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(GetSecretValueRequest.builder()
                .secretId("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn")
                .versionStage(CURRENT_LABEL).build());
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        FileSecretStore fs = kernel.getContext().get(FileSecretStore.class);
        assertEquals(VERSION_ID, fs.get(arn, CURRENT_LABEL).getVersionId());

        // AND cloud has rotated AWSCURRENT. The first download after the restart is the startup sync, held in flight
        CountDownLatch syncInFlight = new CountDownLatch(1);
        CountDownLatch releaseSync = new CountDownLatch(1);
        AtomicInteger currentLabelDownloads = new AtomicInteger();
        lenient().doAnswer((i) -> {
            if (currentLabelDownloads.getAndIncrement() == 0) {
                syncInFlight.countDown();
                releaseSync.await(30, TimeUnit.SECONDS);
            }
            return software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                    .name("Secret1").arn(arn).secretString("rotatedSecretValue").versionId("rotatedVersionId")
                    .versionStages(CURRENT_LABEL).createdDate(Instant.now().minusSeconds(1000)).build();
        }).when(secretClient).getSecret(currentLabelRequest);

        // AND the security service (an HSM in the UAT) is not available yet when the component starts
        lenient().doThrow(KeyLoadingException.class).when(mockSecurityService).getKeyPair(any(), any());
        kernel.getConfig().lookup(SYSTEM_NAMESPACE_KEY, DEVICE_PARAM_PRIVATE_KEY_PATH).withValue("someKey.pem");
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        LocalStoreMap map = kernel.getContext().get(LocalStoreMap.class);
        assertThrows(SecretCryptoException.class, () -> map.getCrypter());

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        try {
            // WHEN the component restarts and reaches RUNNING with the startup sync still in flight
            CountDownLatch secretManagerRunning = new CountDownLatch(1);
            kernel.getContext().addGlobalStateChangeListener((GreengrassService service, State was, State newState) -> {
                if (service.getName().equals(SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                        && State.RUNNING.equals(newState)) {
                    secretManagerRunning.countDown();
                }
            });
            kernel.getContext().get(SecretManagerService.class).requestRestart();
            assertTrue(secretManagerRunning.await(30, TimeUnit.SECONDS), "secret manager did not restart");
            assertTrue(syncInFlight.await(30, TimeUnit.SECONDS), "startup sync never asked for AWSCURRENT");

            // AND the security service becomes available, so the old disk copy could now be decrypted
            URI privateKey = getClass().getResource("privateKey.pem").toURI();
            lenient().doReturn(EncryptionUtils.loadPrivateKeyPair(Paths.get(privateKey))).when(mockSecurityService)
                    .getKeyPair(any(), any());

            // AND a dependent reads the secret without asking for a refresh
            software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest read =
                    new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
            read.setSecretId("Secret1");
            GetSecretValueResponse response = clientV2.getSecretValue(read);

            // THEN it gets the rotated version, never the one reloaded from disk
            assertEquals("rotatedVersionId", response.getVersionId());
            assertEquals("rotatedSecretValue", response.getSecretValue().getSecretString());
        } finally {
            releaseSync.countDown();
        }

        // AND once the startup sync completes, the rotated version is still what is served
        verify(secretClient, timeout(30_000).atLeast(2)).getSecret(currentLabelRequest);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest read =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        read.setSecretId("Secret1");
        GetSecretValueResponse response = clientV2.getSecretValue(read);
        assertEquals("rotatedVersionId", response.getVersionId());
        assertEquals("rotatedSecretValue", response.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_cloud_unreachable_WHEN_component_restarts_THEN_read_without_refresh_served_from_disk(
            ExtensionContext context) throws Exception {
        // Cloud fails below, by design
        ignoreExceptionOfType(context, SecretManagerException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest partialArnRequest = GetSecretValueRequest.builder()
                .secretId("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn")
                .versionStage(CURRENT_LABEL).build();
        // GIVEN the startup sync has persisted the current version
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(partialArnRequest);
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        FileSecretStore fs = kernel.getContext().get(FileSecretStore.class);
        assertEquals(VERSION_ID, fs.get(arn, CURRENT_LABEL).getVersionId());

        // WHEN the device goes offline and the component restarts
        lenient().doThrow(SecretManagerException.class).when(secretClient).getSecret(any());
        CountDownLatch secretManagerRunning = new CountDownLatch(1);
        kernel.getContext().addGlobalStateChangeListener((GreengrassService service, State was, State newState) -> {
            if (service.getName().equals(SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                    && State.RUNNING.equals(newState)) {
                secretManagerRunning.countDown();
            }
        });
        kernel.getContext().get(SecretManagerService.class).requestRestart();
        assertTrue(secretManagerRunning.await(30, TimeUnit.SECONDS), "secret manager did not restart");

        // THEN a read without refresh is served the persisted version
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest read =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        read.setSecretId("Secret1");
        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        GetSecretValueResponse response = clientV2.getSecretValue(read);
        assertEquals(VERSION_ID, response.getVersionId());
        assertEquals("secretValue", response.getSecretValue().getSecretString());

        // AND still is once the startup sync has finished failing
        verify(secretClient, timeout(30_000).atLeast(2)).getSecret(partialArnRequest);
        response = clientV2.getSecretValue(read);
        assertEquals(VERSION_ID, response.getVersionId());
        assertEquals("secretValue", response.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_secret_cannot_be_saved_to_disk_WHEN_ipc_request_with_refresh_THEN_downloaded_secret_is_served(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretCryptoException.class);
        ignoreExceptionOfType(context, GetSecretException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest currentLabelRequest =
                GetSecretValueRequest.builder().secretId(arn).versionStage(CURRENT_LABEL).build();
        // Let the startup sync finish first
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(GetSecretValueRequest.builder()
                .secretId("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn")
                .versionStage(CURRENT_LABEL).build());
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });

        // Newer version identifies the source
        lenient().doReturn(software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                        .name("Secret1").arn(arn).secretString("updatedSecretValue").versionId("updatedVersionId")
                        .versionStages(CURRENT_LABEL).createdDate(Instant.now().minusSeconds(1000000)).build())
                .when(secretClient).getSecret(currentLabelRequest);

        // Break the crypter
        lenient().doThrow(KeyLoadingException.class).when(mockSecurityService).getKeyPair(any(),
                any());
        kernel.getConfig().lookup(SYSTEM_NAMESPACE_KEY, DEVICE_PARAM_PRIVATE_KEY_PATH).withValue("someKey.pem");
        kernel.getContext().runOnPublishQueueAndWait(() -> {
        });
        // Precondition asserted, not assumed
        LocalStoreMap map = kernel.getContext().get(LocalStoreMap.class);
        assertThrows(SecretCryptoException.class, ()->map.getCrypter());

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretExists =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretExists.setSecretId("Secret1");
        secretExists.setVersionId(null);
        secretExists.setRefresh(true);
        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        GetSecretValueResponse response= clientV2.getSecretValue(secretExists);
        // Served from memory, never persisted
        assertEquals(arn, response.getSecretId());
        assertEquals("updatedVersionId", response.getVersionId());
        assertTrue(response.getVersionStage().contains(CURRENT_LABEL));
        assertEquals("updatedSecretValue", response.getSecretValue().getSecretString());

        // Disk keeps the older version
        FileSecretStore fs = kernel.getContext().get(FileSecretStore.class);
        assertEquals(VERSION_ID, fs.get(arn, CURRENT_LABEL).getVersionId());
    }

    @Test
    void GIVEN_secret_service_WHEN_ipc_handler_called_THEN_correct_response_returned() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretExists =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretExists.setSecretId("Secret1");
        secretExists.setVersionId(VERSION_ID);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        GetSecretValueResponse response= clientV2.getSecretValue(secretExists);
        assertEquals("arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh", response.getSecretId());
        assertEquals(VERSION_ID, response.getVersionId());
        assertTrue(response.getVersionStage().contains(CURRENT_LABEL));
        assertEquals("secretValue", response.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_secret_service_WHEN_ipc_request_partialarn_THEN_correct_response_returned(ExtensionContext context)
            throws Exception {
        // Pre-download attempts log not found
        ignoreExceptionOfType(context, GetSecretException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretWithPartialArn =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretWithPartialArn.setSecretId("partialarn");

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        // The startup sync is what populates the name to arn mapping, and it no longer finishes before the
        // component reports RUNNING, so wait for it rather than assuming it has already happened
        GetSecretValueResponse response = getSecretValueOnceDownloaded(clientV2, secretWithPartialArn);
        assertEquals("arn:aws:secretsmanager:us-east-1:999936977227:secret:partialarn-43lYMk", response.getSecretId());
        assertEquals("partialarnid", response.getVersionId());
        assertTrue(response.getVersionStage().contains(CURRENT_LABEL));
        assertEquals("secretValue", response.getSecretValue().getSecretString());
    }

    private GetSecretValueResponse getSecretValueOnceDownloaded(GreengrassCoreIPCClientV2 clientV2,
            software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request) throws Exception {
        long deadline = System.currentTimeMillis() + 30_000;
        while (true) {
            try {
                return clientV2.getSecretValue(request);
            } catch (ResourceNotFoundError e) {
                if (System.currentTimeMillis() >= deadline) {
                    throw e;
                }
                Thread.sleep(100);
            }
        }
    }

    @Test
    void GIVEN_secret_service_WHEN_periodic_refresh_THEN_secret_updated() throws Exception {
        startKernelWithConfig("config_refresh.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest currentLabelRequest =
                GetSecretValueRequest.builder().secretId(arn).versionStage(CURRENT_LABEL).build();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretExists =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretExists.setSecretId("Secret1");
        secretExists.setVersionStage(CURRENT_LABEL);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        // Read before anything newer exists
        GetSecretValueResponse response= clientV2.getSecretValue(secretExists);
        assertEquals(arn, response.getSecretId());
        assertEquals(VERSION_ID, response.getVersionId());
        assertTrue(response.getVersionStage().contains(CURRENT_LABEL));
        assertEquals("secretValue", response.getSecretValue().getSecretString());

        // Newer version, for a later tick
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(currentLabelRequest);
        lenient().doReturn(software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                        .name("Secret1").arn(arn).secretString("updatedSecretValue").versionId("updatedVersionId")
                        .versionStages(CURRENT_LABEL).createdDate(Instant.now().minusSeconds(1000000)).build())
                .when(secretClient).getSecret(currentLabelRequest);

        Thread.sleep(5000); // periodic refresh happens every 3 seconds as per the config.
        GetSecretValueResponse responsse= clientV2.getSecretValue(secretExists);
        assertEquals(arn, responsse.getSecretId());
        assertEquals("updatedVersionId", responsse.getVersionId());
        assertTrue(responsse.getVersionStage().contains(CURRENT_LABEL));
    }

    @Test
    void GIVEN_secret_service_WHEN_ipc_request_with_refresh_THEN_fetch_from_cloud() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest newLabelRequest =
                GetSecretValueRequest.builder().secretId(arn).versionStage("new").build();

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest getSecret =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        getSecret.setSecretId("Secret1");
        getSecret.setVersionStage("new");
        // Read before anything newer exists
        GetSecretValueResponse response= clientV2.getSecretValue(getSecret);
        assertEquals(arn, response.getSecretId());
        assertEquals("id2", response.getVersionId());
        assertEquals("secretValue2", response.getSecretValue().getSecretString());

        // Newer version appears on cloud
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(newLabelRequest);
        lenient().doReturn(software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                        .name("Secret1").arn(arn).secretString("updatedSecretValue").versionId("updatedVersionId")
                        .versionStages("new").createdDate(Instant.now().minusSeconds(1000000)).build())
                .when(secretClient).getSecret(newLabelRequest);

        // Only a request that asks for a refresh picks it up
        getSecret.setRefresh(true);
        GetSecretValueResponse response2= clientV2.getSecretValue(getSecret);
        assertEquals(arn, response2.getSecretId());
        assertEquals("updatedVersionId", response2.getVersionId());
        assertEquals("updatedSecretValue", response2.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_secret_service_with_invalid_cloud_queue_size_WHEN_ipc_request_THEN_request_is_served() throws Exception {
        // Queue size 0 must fall back to the default, or the pool cannot be built and install fails
        startKernelWithConfig("config_invalid_queue_size.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest getSecret =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        getSecret.setSecretId("Secret1");
        getSecret.setVersionStage("new");
        getSecret.setRefresh(true);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        // Async, because only handleRequestAsync runs on that pool
        GetSecretValueResponse response = clientV2.getSecretValueAsync(getSecret).get(30, TimeUnit.SECONDS);
        assertEquals(arn, response.getSecretId());
        assertEquals("id2", response.getVersionId());
        assertEquals("secretValue2", response.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_full_cloud_request_queue_WHEN_ipc_request_THEN_rejected_with_service_error() throws Exception {
        // One in flight, one queued, one rejected
        startKernelWithConfig("config_small_queue_size.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest newLabelRequest =
                GetSecretValueRequest.builder().secretId(arn).versionStage("new").build();

        // Let the startup sync finish with this stub before replacing it
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(newLabelRequest);
        CountDownLatch releaseCloudCalls = new CountDownLatch(1);
        lenient().doAnswer((i) -> {
            releaseCloudCalls.await(1, TimeUnit.MINUTES);
            return software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse.builder()
                    .name("Secret1").arn(arn).secretString("secretValue2").versionId("id2")
                    .versionStages("new").createdDate(Instant.now().minusSeconds(1000000)).build();
        }).when(secretClient).getSecret(newLabelRequest);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        CountDownLatch rejected = new CountDownLatch(1);
        AtomicReference<Throwable> rejection = new AtomicReference<>();
        List<CompletableFuture<GetSecretValueResponse>> responses = new ArrayList<>();
        try {
            for (int i = 0; i < 3; i++) {
                software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest getSecret =
                        new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
                // Full arn reaches the cloud call
                getSecret.setSecretId(arn);
                getSecret.setVersionStage("new");
                getSecret.setRefresh(true);
                CompletableFuture<GetSecretValueResponse> response = clientV2.getSecretValueAsync(getSecret);
                response.whenComplete((result, error) -> {
                    if (error != null) {
                        rejection.set(error.getCause() == null ? error : error.getCause());
                        rejected.countDown();
                    }
                });
                responses.add(response);
            }

            assertTrue(rejected.await(30, TimeUnit.SECONDS), "the request past the queue bound was never rejected");
            assertTrue(rejection.get() instanceof ServiceError, "rejected with " + rejection.get());
            assertThat(rejection.get().getMessage(), containsString("Unable to queue request"));
        } finally {
            releaseCloudCalls.countDown();
        }

        // Drain before teardown
        for (CompletableFuture<GetSecretValueResponse> response : responses) {
            try {
                response.get(30, TimeUnit.SECONDS);
            } catch (Exception e) {
                // Rejected, or still draining
            }
        }
    }
    @Test
    void GIVEN_secret_service_WHEN_ipc_request_with_refresh_fails_THEN_fetch_from_cache(ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        String arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
        GetSecretValueRequest newLabelRequest =
                GetSecretValueRequest.builder().secretId(arn).versionStage("new").build();

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest getSecret =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        getSecret.setSecretId("Secret1");
        getSecret.setVersionStage("new");
        // Cache it while cloud is healthy
        GetSecretValueResponse response= clientV2.getSecretValue(getSecret);
        assertEquals(arn, response.getSecretId());
        assertEquals("id2", response.getVersionId());
        assertEquals("secretValue2", response.getSecretValue().getSecretString());

        // Now cloud fails
        verify(secretClient, timeout(30_000).atLeastOnce()).getSecret(newLabelRequest);
        lenient().doThrow(SecretManagerException.class).when(secretClient).getSecret(newLabelRequest);

        // Refresh falls back to cache
        getSecret.setRefresh(true);
        GetSecretValueResponse response2= clientV2.getSecretValue(getSecret);
        assertEquals(arn, response2.getSecretId());
        assertEquals("id2", response2.getVersionId());
        assertEquals("secretValue2", response2.getSecretValue().getSecretString());
    }

    @Test
    void GIVEN_secret_service_WHEN_ipc_request_unauthorized_THEN_throws_unauthorized_exception() throws Exception {
        startKernelWithConfig("config.yaml", State.RUNNING);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest req =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        req.setSecretId("Secret1");
        req.setVersionId(VERSION_ID);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentWithNoAccessPolicy");
        assertThrows(UnauthorizedError.class, () -> clientV2.getSecretValue(req));
    }

    @Test
    void GIVEN_secret_service_WHEN_ipc_request_get_secret_not_exists_THEN_throw_error(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, GetSecretException.class);
        startKernelWithConfig("config.yaml", State.RUNNING);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest secretNotConfiguredReq =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        secretNotConfiguredReq.setSecretId("secretNotConfigured");
        secretNotConfiguredReq.setVersionId(VERSION_ID);

        GreengrassCoreIPCClientV2 clientV2 = IPCTestUtils.connectV2Client(kernel, "ComponentRequestingSecrets");
        ResourceNotFoundError err = assertThrows(ResourceNotFoundError.class,
                () -> clientV2.getSecretValue(secretNotConfiguredReq));
        assertThat(err.getMessage(), containsString("Secret not configured secretNotConfigured"));
    }
}
