/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.aws.greengrass.secretmanager;

import com.aws.greengrass.config.Configuration;
import com.aws.greengrass.config.Topic;
import com.aws.greengrass.config.UnsupportedInputTypeException;
import com.aws.greengrass.dependency.Context;
import com.aws.greengrass.deployment.DeviceConfiguration;
import com.aws.greengrass.secretmanager.crypto.Crypter;
import com.aws.greengrass.secretmanager.crypto.KeyChain;
import com.aws.greengrass.secretmanager.crypto.MasterKey;
import com.aws.greengrass.secretmanager.crypto.RSAMasterKey;
import com.aws.greengrass.secretmanager.exception.SecretCryptoException;
import com.aws.greengrass.secretmanager.exception.SecretManagerException;
import com.aws.greengrass.secretmanager.exception.v1.GetSecretException;
import com.aws.greengrass.secretmanager.kernel.KernelClient;
import com.aws.greengrass.secretmanager.model.AWSSecretResponse;
import com.aws.greengrass.secretmanager.model.SecretConfiguration;
import com.aws.greengrass.secretmanager.model.SecretDocument;
import com.aws.greengrass.secretmanager.store.FileSecretStore;
import com.aws.greengrass.security.SecurityService;
import com.aws.greengrass.testcommons.testutilities.GGExtension;
import com.aws.greengrass.util.EncryptionUtils;
import com.fasterxml.jackson.core.JsonProcessingException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.mockito.ArgumentCaptor;
import org.mockito.Captor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.sql.Date;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static com.aws.greengrass.componentmanager.KernelConfigResolver.CONFIGURATION_CONFIG_KEY;
import static com.aws.greengrass.secretmanager.SecretManagerService.SECRETS_TOPIC;
import static com.aws.greengrass.testcommons.testutilities.ExceptionLogProtector.ignoreExceptionOfType;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith({MockitoExtension.class, GGExtension.class})
class SecretManagerTest {
    private static final String LATEST_LABEL = "AWSCURRENT";
    private static final String SECRET_NAME_1 = "Secret1";
    private static final String SECRET_NAME_2 = "Secret2";
    private static final String SECRET_NAME_3 = "Secret3";

    private static final String SECRET_VALUE_1 = "password";
    private static final String SECRET_VALUE_2 = "newPassword";
    private static final String SECRET_VALUE_3 = "otherPassword";
    private static final byte[] SECRET_VALUE_BINARY_1 = SECRET_VALUE_1.getBytes();
    private static final byte[] SECRET_VALUE_BINARY_2 = SECRET_VALUE_2.getBytes();
    private static final byte[] SECRET_VALUE_BINARY_3 = SECRET_VALUE_3.getBytes();
    private static final String SECRET_VERSION_1 = UUID.randomUUID().toString();
    private static final String SECRET_VERSION_2 = UUID.randomUUID().toString();
    private static final String SECRET_VERSION_3 = UUID.randomUUID().toString();
    private static final String SECRET_LABEL_1 = "Label1";
    private static final String SECRET_LABEL_2 = "Label2";
    private static final String SECRET_LABEL_3 = "Label3";

    private static final Instant SECRET_DATE_1 = Instant.now();
    private static final Instant SECRET_DATE_2 = Instant.now();

    private static final String ARN_1 = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1-74lYJh";
    private static final String ARN_2 = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret2-32lYsd";
    private static final String ARN_3 = "arn:aws-us-gov:secretsmanager:us-east-1:999936977227:secret:Secret2-32lYsd";
    private static final String PARTIAL_ARN = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret1";

    private String ENCRYPTED_SECRET_1;
    private String ENCRYPTED_SECRET_2;
    private String ENCRYPTED_SECRET_3;
    private String ENCRYPTED_SECRET_BINARY_1;
    private String ENCRYPTED_SECRET_BINARY_2;
    private String ENCRYPTED_SECRET_BINARY_3;
    private Crypter crypter;

    @Mock
    private AWSSecretClient mockAWSSecretClient;

    @Mock
    private FileSecretStore mockDao;

    @Mock
    private DeviceConfiguration mockDeviceConfiguration;

    private LocalStoreMap localStoreMap;

    @Mock
    private KernelClient mockKernelClient;

    private final SecurityService mockSecurityService = spy(new SecurityService(mockDeviceConfiguration));

    private final ExecutorService executorService = Executors.newSingleThreadExecutor();

    @Captor
    ArgumentCaptor<SecretDocument> documentArgumentCaptor;

    @Captor
    ArgumentCaptor<software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest> awsClientRequestCaptor;

    private void loadMockSecrets() throws UnsupportedInputTypeException {
        SecretConfiguration secret1 = SecretConfiguration.builder().arn(ARN_1).build();
        SecretConfiguration secret2 = SecretConfiguration.builder().arn(ARN_2)
                .labels(Arrays.asList(LATEST_LABEL, SECRET_LABEL_1)).build();
        SecretConfiguration secret3 = SecretConfiguration.builder().arn(ARN_3).build();
        ArrayList<SecretConfiguration> config_ = new ArrayList<SecretConfiguration>() {{
            add(secret1);
            add(secret2);
            add(secret3);
        }};
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(config_);
        doReturn(config).when(mockKernelClient).getConfig();
    }

    private void getMockSecretsWithPartialArn() throws UnsupportedInputTypeException {
        SecretConfiguration secret = SecretConfiguration.builder().arn(PARTIAL_ARN).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(new ArrayList<SecretConfiguration>() {{
                    add(secret);
                }});
        doReturn(config).when(mockKernelClient).getConfig();
    }

    @AfterEach
    void teardown() {
        executorService.shutdownNow();
    }

    @BeforeEach
    void setup() throws Exception {
        lenient().doReturn(getClass().getResource("privateKey.pem").toURI()).when(mockSecurityService)
                .getDeviceIdentityPrivateKeyURI();
        lenient().doReturn(getClass().getResource("cert.pem").toURI()).when(mockSecurityService)
                .getDeviceIdentityCertificateURI();
        Configuration mockConfiguration = mock(Configuration.class);
        lenient().when(mockKernelClient.getConfig()).thenReturn(mockConfiguration);
        Topic mockTopic = mock(Topic.class);
        lenient().when(mockConfiguration.lookup(anyString(), anyString(), anyString())).thenReturn(mockTopic);
        KeyPair kp = EncryptionUtils.loadPrivateKeyPair(Paths.get(getClass().getResource("privateKey.pem").toURI()));

        MasterKey masterKey = RSAMasterKey.createInstance(kp.getPublic(), kp.getPrivate());
        KeyChain keyChain = new KeyChain();
        keyChain.addMasterKey(masterKey);
        this.crypter = new Crypter(keyChain);
        ENCRYPTED_SECRET_1 = Base64.getEncoder()
                .encodeToString(crypter.encrypt(SECRET_VALUE_1.getBytes(StandardCharsets.UTF_8), ARN_1));
        ENCRYPTED_SECRET_2 = Base64.getEncoder()
                .encodeToString(crypter.encrypt(SECRET_VALUE_2.getBytes(StandardCharsets.UTF_8), ARN_2));
        ENCRYPTED_SECRET_3 = Base64.getEncoder()
                .encodeToString(crypter.encrypt(SECRET_VALUE_3.getBytes(StandardCharsets.UTF_8), ARN_3));
        ENCRYPTED_SECRET_BINARY_1 = Base64.getEncoder().encodeToString(crypter.encrypt(SECRET_VALUE_BINARY_1, ARN_1));
        ENCRYPTED_SECRET_BINARY_2 = Base64.getEncoder().encodeToString(crypter.encrypt(SECRET_VALUE_BINARY_2, ARN_2));
        ENCRYPTED_SECRET_BINARY_3 = Base64.getEncoder().encodeToString(crypter.encrypt(SECRET_VALUE_BINARY_3, ARN_3));
        localStoreMap = new LocalStoreMap(mockSecurityService, mockDao, mockDeviceConfiguration);
    }

    private GetSecretValueResponse getMockSecret(String name, String arn, Instant date, String secretString,
                                                 byte[] secretBinary, String versionId, List<String> versionStages) {
        if (secretBinary != null) {
            return GetSecretValueResponse.builder().name(name).arn(arn).createdDate(date).secretString(secretString)
                    .secretBinary(SdkBytes.fromByteArray(secretBinary)).versionId(versionId)
                    .versionStages(versionStages).build();
        } else {
            return GetSecretValueResponse.builder().name(name).arn(arn).createdDate(date).secretString(secretString)
                    .secretBinary(null).versionId(versionId).versionStages(versionStages).build();
        }
    }

    private GetSecretValueResponse getMockSecretA() {
        return getMockSecret(SECRET_NAME_1, ARN_1, SECRET_DATE_1, SECRET_VALUE_1, SECRET_VALUE_BINARY_1,
                SECRET_VERSION_1, Arrays.asList(LATEST_LABEL, SECRET_LABEL_1));
    }

    private GetSecretValueResponse getMockSecretAWithSecretString() {
        return getMockSecret(SECRET_NAME_1, ARN_1, SECRET_DATE_1, SECRET_VALUE_1, null, SECRET_VERSION_1,
                Arrays.asList(LATEST_LABEL, SECRET_LABEL_1));
    }

    private GetSecretValueResponse getMockSecretB() {
        return getMockSecret(SECRET_NAME_2, ARN_2, SECRET_DATE_2, SECRET_VALUE_2, SECRET_VALUE_BINARY_2,
                SECRET_VERSION_2, Arrays.asList(LATEST_LABEL, SECRET_LABEL_2));
    }

    private GetSecretValueResponse getMockSecretBWithSecretBinary() {
        return getMockSecret(SECRET_NAME_2, ARN_2, SECRET_DATE_2, null, SECRET_VALUE_BINARY_2, SECRET_VERSION_2,
                Arrays.asList(LATEST_LABEL, SECRET_LABEL_2));
    }

    private GetSecretValueResponse getMockSecretCWithSecretBinary() {
        return getMockSecret(SECRET_NAME_3, ARN_3, SECRET_DATE_2, null, SECRET_VALUE_BINARY_3, SECRET_VERSION_3,
                Arrays.asList(LATEST_LABEL, SECRET_LABEL_2));
    }

    private AWSSecretResponse loadMockDaoSecretA() {
        return AWSSecretResponse.builder().name(SECRET_NAME_1).arn(ARN_1).createdDate(SECRET_DATE_1.toEpochMilli())
                .encryptedSecretString(ENCRYPTED_SECRET_1).encryptedSecretBinary(ENCRYPTED_SECRET_BINARY_1)
                .versionStages(Arrays.asList(LATEST_LABEL, SECRET_LABEL_1)).versionId(SECRET_VERSION_1)
                .build();
    }

    private AWSSecretResponse loadMockDaoSecretB() {
        return AWSSecretResponse.builder().name(SECRET_NAME_2).arn(ARN_2).createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretString(ENCRYPTED_SECRET_2).encryptedSecretBinary(ENCRYPTED_SECRET_BINARY_2)
                .versionStages(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2)).versionId(SECRET_VERSION_2)
                .build();
    }

    private AWSSecretResponse loadMockDaoSecretAWithSecretString() {
        return AWSSecretResponse.builder().name(SECRET_NAME_1).arn(ARN_1).createdDate(SECRET_DATE_1.toEpochMilli())
                .encryptedSecretString(ENCRYPTED_SECRET_1)
                .versionStages(Arrays.asList(LATEST_LABEL, SECRET_LABEL_1)).versionId(SECRET_VERSION_1)
                .build();
    }

    private AWSSecretResponse loadMockDaoSecretBWithSecretBinary() {
        return AWSSecretResponse.builder().name(SECRET_NAME_2).arn(ARN_2).createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretBinary(ENCRYPTED_SECRET_BINARY_2)
                .versionStages(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2)).versionId(SECRET_VERSION_2)
                .build();
    }

    private AWSSecretResponse loadMockDaoSecretCWithSecretBinary() {
        return AWSSecretResponse.builder().name(SECRET_NAME_3).arn(ARN_3).createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretBinary(ENCRYPTED_SECRET_BINARY_3)
                .versionStages(Arrays.asList(LATEST_LABEL, SECRET_LABEL_3)).versionId(SECRET_VERSION_3)
                .build();
    }

    @Test
    void GIVEN_secret_manager_WHEN_get_secret_request_with_unresponsive_crypter_THEN_secret_is_returned(ExtensionContext context) throws Exception {
        // GIVEN
        ignoreExceptionOfType(context, SecretCryptoException.class);

        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretAWithSecretString());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretAWithSecretString());
        when(mockDao.getAll())
                .thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        LocalStoreMap mockLocalStoreMap = mock(LocalStoreMap.class);
        when(mockLocalStoreMap.decrypt(any(AWSSecretResponse.class))).thenThrow(new SecretCryptoException("Mock exception"));
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, mockLocalStoreMap);

        // WHEN
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = sm.getSecret(request);

        // THEN
        assertEquals(SECRET_VALUE_1, response.getSecretValue().getSecretString());
        assertNull(response.getSecretValue().getSecretBinary());
    }

    @Test
    void GIVEN_cloud_secret_WHEN_binary_secret_set_THEN_only_binary_returned() throws Exception {
        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any()))
                .thenReturn(getMockSecretAWithSecretString())
                .thenReturn(getMockSecretBWithSecretBinary())
                .thenReturn(getMockSecretCWithSecretBinary());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretAWithSecretString());
        storedSecrets.add(loadMockDaoSecretBWithSecretBinary());
        storedSecrets.add(loadMockDaoSecretCWithSecretBinary());
        when(mockDao.getAll())
                .thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao,mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse getSecretValueResult = sm.getSecret(request);

        assertEquals(SECRET_VALUE_1, getSecretValueResult.getSecretValue().getSecretString());
        assertNull(getSecretValueResult.getSecretValue().getSecretBinary());

        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_2);
        getSecretValueResult = sm.getSecret(request);

        assertNull(getSecretValueResult.getSecretValue().getSecretString());
        assertArrayEquals(SECRET_VALUE_BINARY_2, getSecretValueResult.getSecretValue().getSecretBinary());

        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_3);
        getSecretValueResult = sm.getSecret(request);

        assertNull(getSecretValueResult.getSecretValue().getSecretString());
        assertArrayEquals(SECRET_VALUE_BINARY_3, getSecretValueResult.getSecretValue().getSecretBinary());
    }

    @Test
    void GIVEN_secret_manager_WHEN_sync_from_cloud_with_partial_arn_THEN_secrets_are_loaded() throws Exception {
        getMockSecretsWithPartialArn();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA()).thenReturn(getMockSecretB());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_1, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_1, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_1, getSecretValueResult.getVersionStage().get(1));
    }

    @Test
    void GIVEN_secret_manager_WHEN_ipc_req_with_refresh_throws_ex_THEN_load_from_cache(ExtensionContext context)
            throws Exception {
        loadMockSecrets();
        ignoreExceptionOfType(context, SecretManagerException.class);
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA()).thenReturn(getMockSecretB());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();

        request.setSecretId(SECRET_NAME_1);
        request.setRefresh(true);

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_1, response.getSecretValue().getSecretBinary());
        assertEquals(ARN_1, response.getSecretId());
        assertEquals(SECRET_VERSION_1, response.getVersionId());
        assertEquals(2, response.getVersionStage().size());
        assertEquals(LATEST_LABEL, response.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_1, response.getVersionStage().get(1));
    }

    @Test
    void GIVEN_secret_manager_WHEN_sync_from_cloud_THEN_secrets_are_loaded() throws Exception {
        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA()).thenReturn(getMockSecretB());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());
        storedSecrets.add(loadMockDaoSecretB());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_1, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_1, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_1, getSecretValueResult.getVersionStage().get(1));

        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_2);
        getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_2, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_2, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_2, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_2, getSecretValueResult.getVersionStage().get(1));

        // Make a request with a label
        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        request.setVersionStage(SECRET_LABEL_1);
        getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_1, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_1, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_1, getSecretValueResult.getVersionStage().get(1));

        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_2);
        request.setVersionStage(SECRET_LABEL_2);
        getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_2, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_2, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_2, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_2, getSecretValueResult.getVersionStage().get(1));

        // Make a request with version id now
        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        request.setVersionId(SECRET_VERSION_1);
        getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_1, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_1, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_1, getSecretValueResult.getVersionStage().get(1));

        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_2);
        request.setVersionId(SECRET_VERSION_2);
        getSecretValueResult = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_2, getSecretValueResult.getSecretValue().getSecretBinary());
        assertEquals(ARN_2, getSecretValueResult.getSecretId());
        assertEquals(SECRET_VERSION_2, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStage().size());
        assertEquals(LATEST_LABEL, getSecretValueResult.getVersionStage().get(0));
        assertEquals(SECRET_LABEL_2, getSecretValueResult.getVersionStage().get(1));
    }

    @Test
    void GIVEN_secret_manager_WHEN_sync_from_cloud_THEN_v1_secret_api_works() throws Exception {
        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretAWithSecretString())
                .thenReturn(getMockSecretBWithSecretBinary());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretAWithSecretString());
        storedSecrets.add(loadMockDaoSecretBWithSecretBinary());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest request =
                com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_NAME_1)
                        .build();
        com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult getSecretValueResult = sm.getSecret(request);

        assertEquals(SECRET_VALUE_1, getSecretValueResult.getSecretString());
        assertEquals(Date.from(SECRET_DATE_1), getSecretValueResult.getCreatedDate());
        assertEquals(SECRET_NAME_1, getSecretValueResult.getName());
        assertEquals(ARN_1, getSecretValueResult.getArn());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStages().size());
        assertThat(getSecretValueResult.getVersionStages(), hasItem(LATEST_LABEL));
        assertThat(getSecretValueResult.getVersionStages(), hasItem(SECRET_LABEL_1));

        request = com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_NAME_2)
                .build();
        getSecretValueResult = sm.getSecret(request);

        assertEquals(ByteBuffer.wrap(SECRET_VALUE_BINARY_2), getSecretValueResult.getSecretBinary());
        assertEquals(Date.from(SECRET_DATE_2), getSecretValueResult.getCreatedDate());
        assertEquals(SECRET_NAME_2, getSecretValueResult.getName());
        assertEquals(ARN_2, getSecretValueResult.getArn());
        assertEquals(SECRET_VERSION_2, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStages().size());
        assertThat(getSecretValueResult.getVersionStages(), hasItem(LATEST_LABEL));
        assertThat(getSecretValueResult.getVersionStages(), hasItem(SECRET_LABEL_2));

        // Make a request with a label
        request = com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_NAME_1)
                .versionStage(SECRET_LABEL_1).build();
        getSecretValueResult = sm.getSecret(request);

        assertEquals(SECRET_VALUE_1, getSecretValueResult.getSecretString());
        assertEquals(Date.from(SECRET_DATE_1), getSecretValueResult.getCreatedDate());
        assertEquals(SECRET_NAME_1, getSecretValueResult.getName());
        assertEquals(ARN_1, getSecretValueResult.getArn());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStages().size());
        assertThat(getSecretValueResult.getVersionStages(), hasItem(LATEST_LABEL));
        assertThat(getSecretValueResult.getVersionStages(), hasItem(SECRET_LABEL_1));

        request = com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_NAME_2)
                .versionStage(SECRET_LABEL_2).build();
        getSecretValueResult = sm.getSecret(request);

        assertEquals(ByteBuffer.wrap(SECRET_VALUE_BINARY_2), getSecretValueResult.getSecretBinary());
        assertEquals(Date.from(SECRET_DATE_2), getSecretValueResult.getCreatedDate());
        assertEquals(SECRET_NAME_2, getSecretValueResult.getName());
        assertEquals(ARN_2, getSecretValueResult.getArn());
        assertEquals(SECRET_VERSION_2, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStages().size());
        assertThat(getSecretValueResult.getVersionStages(), hasItem(LATEST_LABEL));
        assertThat(getSecretValueResult.getVersionStages(), hasItem(SECRET_LABEL_2));

        // Make a request with version id now
        request = com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_NAME_1)
                .versionId(SECRET_VERSION_1).build();
        getSecretValueResult = sm.getSecret(request);

        assertEquals(SECRET_VALUE_1, getSecretValueResult.getSecretString());
        assertEquals(ARN_1, getSecretValueResult.getArn());
        assertEquals(SECRET_NAME_1, getSecretValueResult.getName());
        assertEquals(Date.from(SECRET_DATE_1), getSecretValueResult.getCreatedDate());
        assertEquals(SECRET_VERSION_1, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStages().size());
        assertThat(getSecretValueResult.getVersionStages(), hasItem(LATEST_LABEL));
        assertThat(getSecretValueResult.getVersionStages(), hasItem(SECRET_LABEL_1));

        request = com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest.builder().secretId(SECRET_NAME_2)
                .versionId(SECRET_VERSION_2).build();
        getSecretValueResult = sm.getSecret(request);

        assertEquals(ByteBuffer.wrap(SECRET_VALUE_BINARY_2), getSecretValueResult.getSecretBinary());
        assertEquals(Date.from(SECRET_DATE_2), getSecretValueResult.getCreatedDate());
        assertEquals(SECRET_NAME_2, getSecretValueResult.getName());
        assertEquals(ARN_2, getSecretValueResult.getArn());
        assertEquals(SECRET_VERSION_2, getSecretValueResult.getVersionId());
        assertEquals(2, getSecretValueResult.getVersionStages().size());
        assertThat(getSecretValueResult.getVersionStages(), hasItem(LATEST_LABEL));
        assertThat(getSecretValueResult.getVersionStages(), hasItem(SECRET_LABEL_2));
    }


    @Test
    void GIVEN_secret_manager_WHEN_invalid_arn_THEN_secrets_are_not_loaded(ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        when(mockDao.getAll()).thenReturn(mock(SecretDocument.class));
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao,mockKernelClient, localStoreMap);
        String invalidArn = "randomArn";
        SecretConfiguration secret1 = SecretConfiguration.builder().arn(ARN_1).build();
        SecretConfiguration secret2 = SecretConfiguration.builder().arn(invalidArn)
                .labels(Arrays.asList(LATEST_LABEL, SECRET_LABEL_1)).build();
        List<SecretConfiguration> configuredSecrets = new ArrayList<SecretConfiguration>() {{
            add(secret1);
            add(secret2);
        }};
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(configuredSecrets);
        doReturn(config).when(mockKernelClient).getConfig();
        sm.syncFromCloud();

        // verify that we only called aws cloud for ARN_1 and skipped invalidArn
        verify(mockAWSSecretClient, times(1)).getSecret(awsClientRequestCaptor.capture());
        List<software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest> awsRequest =
                awsClientRequestCaptor.getAllValues();
        assertEquals(1, awsRequest.size());
        assertEquals(ARN_1, awsRequest.get(0).secretId());
    }

    @Test
    void GIVEN_secret_manager_WHEN_empty_secret_config_THEN_local_secrets_are_removed(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);

        // Load one secret from local and verify
        sm.reloadCache();
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        assertEquals(SECRET_VALUE_1, new String(sm.getSecret(request).getSecretValue().getSecretBinary()));

        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(new ArrayList<>());
        doReturn(config).when(mockKernelClient).getConfig();
        // Now pass in empty config and assert no secret is saved
        sm.syncFromCloud();
        verify(mockDao, times(1)).saveAll(documentArgumentCaptor.capture());
        assertEquals(0, documentArgumentCaptor.getValue().getSecrets().size());

        // Load doc and assert secret removed
        when(mockDao.getAll()).thenReturn(documentArgumentCaptor.getValue());
        sm.reloadCache();
        try {
            sm.getSecret(request);
        } catch (GetSecretException e) {
            assertEquals("Secret not configured " + SECRET_NAME_1, e.getMessage());
            assertEquals(404, e.getStatus());
        }
    }

    @Test
    void GIVEN_secret_manager_WHEN_cloud_errors_THEN_secrets_are_not_loaded(ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        ignoreExceptionOfType(context, IOException.class);
        loadMockSecrets();
        when(mockDao.getAll()).thenReturn(mock(SecretDocument.class));
        when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao,  mockKernelClient, localStoreMap);
        // Secrets should not be loaded as the secret fails and should throw SecretManagerException
        sm.syncFromCloud();
        verify(mockAWSSecretClient, times(4)).getSecret(any());
        verify(mockDao, times(0)).saveAll(any());

        // Now, update the aws client to return a result and then throw SecretManagerException for second secret
        // Secrets should not be loaded as one secret fails and should throw SecretManagerException
        reset(mockAWSSecretClient);
        reset(mockDao);
        when(mockDao.getAll()).thenReturn(mock(SecretDocument.class));
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA()).thenThrow(SecretManagerException.class);
        sm.syncFromCloud();

        verify(mockAWSSecretClient, times(4)).getSecret(any());
        verify(mockDao, times(1)).saveAll(any());

        // Now, update the aws client to return a result and then throw IOException for second secret
        // Secrets should not be loaded as one secret fails and should throw SecretManagerException
        reset(mockAWSSecretClient);
        reset(mockDao);
        when(mockDao.getAll()).thenReturn(mock(SecretDocument.class));

        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA()).thenReturn(getMockSecretB());
        sm.syncFromCloud();
        verify(mockAWSSecretClient, times(4)).getSecret(any());
        // Config is unchanged since the first sync, so syncWithConfig/reloadCache is skipped. saveAll here is
        // driven only by cloud downloads that differ from the store; against the same empty mock store one save
        // is produced.
        verify(mockDao, times(1)).saveAll(any());
    }

    @Test
    void GIVEN_secret_manager_WHEN_network_error_THEN_local_store_is_not_updated(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        loadMockSecrets();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(Collections.singletonList(loadMockDaoSecretA())).build());
        when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        verify(mockDao, times(0)).saveAll(any());
    }

    @Test
    void GIVEN_secret_manager_WHEN_some_label_error_THEN_throws_for_non_network_error(ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, IOException.class);
        ignoreExceptionOfType(context, SecretManagerException.class);

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        SecretConfiguration secret =
                SecretConfiguration.builder().arn(ARN_2).labels(Arrays.asList(LATEST_LABEL, SECRET_LABEL_1)).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(Collections.singletonList(secret));
        doReturn(config).when(mockKernelClient).getConfig();

        AWSSecretResponse secondSec =
                AWSSecretResponse.builder().name(SECRET_NAME_2).arn(ARN_2).createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretString(ENCRYPTED_SECRET_2).encryptedSecretBinary(ENCRYPTED_SECRET_BINARY_2)
                .versionStages(Arrays.asList(SECRET_LABEL_1)).versionId(SECRET_VERSION_1)
                .build();

        // First sync: reconcile runs (config changed from empty). Both label downloads fail, so nothing new is
        // persisted and the reconciled set already matches the store -> no saveAll.
        when(mockDao.getAll())
                .thenReturn(SecretDocument.builder().secrets(Arrays.asList(loadMockDaoSecretB(), secondSec)).build());
        when(mockAWSSecretClient.getSecret(any()))
                .thenThrow(SecretManagerException.class).thenThrow(SecretManagerException.class);
        sm.syncFromCloud();
        // No successful cloud download, then do not update local store
        verify(mockDao, times(0)).saveAll(documentArgumentCaptor.capture());

        reset(mockAWSSecretClient);
        reset(mockDao);
        // Subsequent sync, config unchanged so reconcile is skipped. One label download succeeds with a version
        // that differs from the store, so updateWithSecret persists it; the other label errors and is ignored.
        when(mockDao.getAll())
                .thenReturn(SecretDocument.builder().secrets(Arrays.asList(loadMockDaoSecretB(), secondSec)).build());
        when(mockAWSSecretClient.getSecret(any()))
                .thenReturn(getMockSecretB()).thenThrow(SecretManagerException.class);
        sm.syncFromCloud();
        verify(mockDao, times(1)).saveAll(documentArgumentCaptor.capture());
    }

    @Test
    void GIVEN_unchanged_config_WHEN_sync_from_cloud_repeated_THEN_store_and_cache_reconciled_only_once(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        // GIVEN a mock LocalStoreMap so we can count syncWithConfig (the store+cache reconcile) invocations
        LocalStoreMap mockLocalStoreMap = mock(LocalStoreMap.class);
        when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);

        SecretConfiguration secret = SecretConfiguration.builder().arn(ARN_1).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(Collections.singletonList(secret));
        doReturn(config).when(mockKernelClient).getConfig();

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, mockLocalStoreMap);

        // WHEN sync runs three times with the same configuration
        sm.syncFromCloud();
        sm.syncFromCloud();
        sm.syncFromCloud();

        // THEN the store/cache reconcile happens only on the first sync (config changed from empty to configured)
        verify(mockLocalStoreMap, times(1)).syncWithConfig(any());

        // WHEN the configuration changes (a second secret is added)
        Configuration newConfig = new Configuration(new Context());
        newConfig.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC)
                .withValueChecked(Arrays.asList(secret, SecretConfiguration.builder().arn(ARN_2).build()));
        doReturn(newConfig).when(mockKernelClient).getConfig();
        sm.syncFromCloud();

        // THEN the reconcile runs again exactly once more
        verify(mockLocalStoreMap, times(2)).syncWithConfig(any());
    }


    @Test
    void GIVEN_secret_manager_WHEN_load_from_disk_fails_THEN_throws(ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);

        doThrow(SecretManagerException.class).when(mockDao).getAll();

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        assertThrows(SecretManagerException.class, sm::reloadCache);
    }

    @Test
    void GIVEN_secret_manager_WHEN_unable_to_decrypt_THEN_load_from_disk_doesnt_throw(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretCryptoException.class);
        AWSSecretResponse mockSecret = mock(AWSSecretResponse.class);
        when(mockSecret.getArn()).thenReturn(ARN_1);
        when(mockSecret.getName()).thenReturn(SECRET_NAME_1);
        when(mockSecret.getEncryptedSecretString()).thenReturn(Base64.getEncoder().encodeToString("test".getBytes()));
        List<AWSSecretResponse> listSecrets = new ArrayList<>();
        listSecrets.add(mockSecret);
        SecretDocument diskSecrets = SecretDocument.builder().secrets(listSecrets).build();
        when(mockDao.getAll()).thenReturn(diskSecrets);

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        // This will throw as encrypted string is invalid format for crypter
        sm.reloadCache();
    }

    @Test
    void GIVEN_secret_manager_WHEN_sync_from_cloud_THEN_default_label_always_downloaded(ExtensionContext context)
            throws Exception {
        loadMockSecrets();
        ignoreExceptionOfType(context, SecretManagerException.class);
        when(mockDao.getAll()).thenReturn(mock(SecretDocument.class));
        when(mockAWSSecretClient.getSecret(awsClientRequestCaptor.capture())).thenReturn(getMockSecretA())
                .thenReturn(getMockSecretB());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();
        verify(mockDao, times(2)).saveAll(documentArgumentCaptor.capture());

        List<software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest> awsRequests =
                awsClientRequestCaptor.getAllValues();
        assertEquals(4, awsRequests.size());
        assertEquals(3, awsRequests.stream().filter(r->r.versionStage().equals(LATEST_LABEL)).count());
    }

    @Test
    void GIVEN_secret_manager_WHEN_get_called_with_invalid_request_THEN_proper_errors_are_returned() throws Exception {
        loadMockSecrets();
        SecretManager sm = new SecretManager(mockAWSSecretClient,mockDao,mockKernelClient, localStoreMap);
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        try {
            sm.getSecret(request);
        } catch (GetSecretException response) {
            assertEquals(400, response.getStatus());
            assertEquals("SecretId absent in the request", response.getMessage());
        }

        // Actually load the secrets
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA()).thenReturn(getMockSecretB());
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());
        storedSecrets.add(loadMockDaoSecretB());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());
        sm.syncFromCloud();

        // Create a request for secret with both version and label
        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        request.setVersionId(SECRET_VERSION_1);
        request.setVersionStage(SECRET_LABEL_1);
        try {
            sm.getSecret(request);
        } catch (GetSecretException response) {
            assertEquals(400, response.getStatus());
            assertEquals("Both versionId and Stage are set in the request", response.getMessage());
        }

        // Create a request for secret with an invalid version
        String invalidVersion = "InvalidVersion";
        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        request.setVersionId(invalidVersion);
        try {
            sm.getSecret(request);
        } catch (GetSecretException response) {
            assertEquals(404, response.getStatus());
            assertEquals("Version Id " + invalidVersion + " not found for secret " + SECRET_NAME_1,
                    response.getMessage());
        }

        // Create a request for secret with an invalid label
        String invalidLabel = "InvalidLabel";
        request = new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_1);
        request.setVersionStage(invalidLabel);
        try {
            sm.getSecret(request);
        } catch (GetSecretException response) {
            assertEquals(404, response.getStatus());
            assertEquals("Version stage " + invalidLabel + " not found for secret " + SECRET_NAME_1,
                    response.getMessage());
        }
    }

    @Test
    void GIVEN_secret_manager_WHEN_validate_secret_with_friendly_name_THEN_proper_results_are_returned() throws Exception {
        // GIVEN
        loadMockSecrets();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        String arn1 = sm.validateSecretId("Secret1");
        assertEquals(arn1, ARN_1);

        String arn2 = sm.validateSecretId(PARTIAL_ARN);
        assertEquals(arn2, PARTIAL_ARN);

        try {
            sm.validateSecretId("Secret1-74lYJh");
        } catch (Exception e) {
            assertTrue(e instanceof GetSecretException);
            GetSecretException getSecretException = (GetSecretException) e;
            assertEquals(getSecretException.getStatus(), 404);
            assertEquals(getSecretException.getMessage(), "Secret not configured Secret1-74lYJh");
        }

        try {
            sm.validateSecretId("Secret4");
        } catch (Exception e) {
            assertTrue(e instanceof GetSecretException);
            GetSecretException getSecretException = (GetSecretException) e;
            assertEquals(getSecretException.getStatus(), 404);
            assertEquals(getSecretException.getMessage(), "Secret not configured Secret4");
        }
    }

    @Test
    void GIVEN_friendly_name_not_in_cache_WHEN_validate_secret_THEN_resolves_arn_from_configured_secrets()
            throws Exception {
        // GIVEN a secret configured by a full ARN whose friendly name is "Secret3", with an empty cache
        // (no sync has populated nameToArnMap). This exercises the getArnFromCache friendly-name fallback that
        // resolves a name to its configured ARN via doesSecretNameMatchWithConfiguredArn.
        String secret3Arn = "arn:aws:secretsmanager:us-east-1:999936977227:secret:Secret3-9tAbCd";
        SecretConfiguration configuredSecret3 = SecretConfiguration.builder().arn(secret3Arn).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC)
                .withValueChecked(Collections.singletonList(configuredSecret3));
        doReturn(config).when(mockKernelClient).getConfig();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);

        // WHEN resolving by the friendly name while it is absent from the cache
        String resolvedArn = sm.validateSecretId("Secret3");

        // THEN it resolves to the configured ARN via the friendly-name fallback
        assertEquals(secret3Arn, resolvedArn);
    }

    @Test
    void GIVEN_secret_missing_from_cache_WHEN_validate_secret_THEN_only_that_secret_is_decrypted()
            throws Exception {
        // GIVEN all secrets present on disk, cache empty
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());    // ARN_1
        storedSecrets.add(loadMockDaoSecretB());    // ARN_2
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());

        // Use a mock LocalStoreMap so we can count decrypt() invocations per secret
        LocalStoreMap mockLocalStoreMap = mock(LocalStoreMap.class);
        when(mockLocalStoreMap.decrypt(any(AWSSecretResponse.class))).thenAnswer(inv -> {
            AWSSecretResponse r = inv.getArgument(0);
            return getMockSecret(r.getName(), r.getArn(), SECRET_DATE_1, null,
                    SECRET_VALUE_BINARY_1, r.getVersionId(), r.getVersionStages());
        });

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, mockLocalStoreMap);

        // WHEN a single missing secret is requested by full ARN, triggering a selective load
        String arn = sm.validateSecretId(ARN_1);

        // THEN only ARN_1 is decrypted; ARN_2 on disk is left untouched (no full reload)
        assertEquals(ARN_1, arn);
        verify(mockLocalStoreMap, times(1)).decrypt(argThat(r -> r != null && ARN_1.equals(r.getArn())));
        verify(mockLocalStoreMap, never()).decrypt(argThat(r -> r != null && ARN_2.equals(r.getArn())));
    }

    @Test
    void GIVEN_partial_arn_missing_from_cache_WHEN_validate_secret_THEN_matching_secret_is_decrypted()
            throws Exception {
        // GIVEN Secret1 present on disk under its full ARN (ARN_1 == PARTIAL_ARN + "-74lYJh"), and Secret2
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretA());    // ARN_1 matches PARTIAL_ARN
        storedSecrets.add(loadMockDaoSecretB());    // ARN_2 must not match
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());

        LocalStoreMap mockLocalStoreMap = mock(LocalStoreMap.class);
        when(mockLocalStoreMap.decrypt(any(AWSSecretResponse.class))).thenAnswer(inv -> {
            AWSSecretResponse r = inv.getArgument(0);
            return getMockSecret(r.getName(), r.getArn(), SECRET_DATE_1, null,
                    SECRET_VALUE_BINARY_1, r.getVersionId(), r.getVersionStages());
        });

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, mockLocalStoreMap);

        // WHEN a cache miss is triggered using the partial ARN
        String arn = sm.validateSecretId(PARTIAL_ARN);

        // THEN the partial ARN is returned as-is, only the matching full ARN is decrypted, ARN_2 untouched
        assertEquals(PARTIAL_ARN, arn);
        verify(mockLocalStoreMap, times(1)).decrypt(argThat(r -> r != null && ARN_1.equals(r.getArn())));
        verify(mockLocalStoreMap, never()).decrypt(argThat(r -> r != null && ARN_2.equals(r.getArn())));
    }

    @Test
    void GIVEN_label_on_disk_but_not_in_cache_WHEN_get_by_label_THEN_served_from_disk_without_cloud_call(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        // Label2 configured, so cloud would be asked
        configureSecret2WithBothLabels();
        // Fresh records: the code mutates versionStages
        when(mockDao.getAll()).thenAnswer((i) -> SecretDocument.builder()
                .secrets(Arrays.asList(diskRecord(LATEST_LABEL, SECRET_VERSION_1, SECRET_VALUE_BINARY_1),
                        diskRecord(SECRET_LABEL_2, SECRET_VERSION_3, SECRET_VALUE_BINARY_3))).build());
        when(mockAWSSecretClient.getSecret(
                software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest.builder()
                        .secretId(ARN_2).versionStage(LATEST_LABEL).build()))
                .thenReturn(getMockSecret(SECRET_NAME_2, ARN_2, SECRET_DATE_2, null, SECRET_VALUE_BINARY_2,
                        SECRET_VERSION_2, Collections.singletonList(LATEST_LABEL)));
        when(mockAWSSecretClient.getSecret(
                software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest.builder()
                        .secretId(ARN_2).versionStage(SECRET_LABEL_2).build()))
                .thenThrow(SecretManagerException.class);

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();
        reset(mockAWSSecretClient);

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(ARN_2);
        request.setVersionStage(SECRET_LABEL_2);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = sm.getSecret(request);

        assertArrayEquals(SECRET_VALUE_BINARY_3, response.getSecretValue().getSecretBinary());
        assertEquals(SECRET_VERSION_3, response.getVersionId());
        verify(mockAWSSecretClient, never()).getSecret(any());

        // AWSCURRENT must not roll back
        request.setVersionStage(LATEST_LABEL);
        response = sm.getSecret(request);
        assertArrayEquals(SECRET_VALUE_BINARY_2, response.getSecretValue().getSecretBinary());
        assertEquals(SECRET_VERSION_2, response.getVersionId());
    }

    private void configureSecret2WithBothLabels() throws Exception {
        configureSecret2(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2));
    }

    private void configureSecret2(List<String> labels) throws Exception {
        SecretConfiguration secret = SecretConfiguration.builder().arn(ARN_2).labels(labels).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC)
                .withValueChecked(new ArrayList<>(Collections.singletonList(secret)));
        lenient().doReturn(config).when(mockKernelClient).getConfig();
    }

    @Test
    void GIVEN_label_removed_from_configuration_WHEN_get_by_its_version_id_THEN_not_found(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        ignoreExceptionOfType(context, GetSecretException.class);
        configureSecret2WithBothLabels();
        when(mockDao.getAll()).thenAnswer((i) -> SecretDocument.builder()
                .secrets(Arrays.asList(diskRecord(LATEST_LABEL, SECRET_VERSION_1, SECRET_VALUE_BINARY_1),
                        diskRecord(SECRET_LABEL_2, SECRET_VERSION_3, SECRET_VALUE_BINARY_3))).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.reloadCache();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(ARN_2);
        request.setVersionId(SECRET_VERSION_3);
        assertEquals(SECRET_VERSION_3, sm.getSecret(request).getVersionId());

        // Label2 deconfigured, so its version leaves disk
        configureSecret2(Collections.singletonList(LATEST_LABEL));
        when(mockDao.getAll()).thenAnswer((i) -> SecretDocument.builder().secrets(Collections.singletonList(
                diskRecord(LATEST_LABEL, SECRET_VERSION_1, SECRET_VALUE_BINARY_1))).build());
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecret(SECRET_NAME_2, ARN_2, SECRET_DATE_2,
                null, SECRET_VALUE_BINARY_2, SECRET_VERSION_2, Collections.singletonList(LATEST_LABEL)));
        sm.syncFromCloud();

        GetSecretException e = assertThrows(GetSecretException.class, () -> sm.getSecret(request));
        assertEquals(404, e.getStatus());
    }

    private AWSSecretResponse diskRecord(String label, String versionId, byte[] value) throws Exception {
        return AWSSecretResponse.builder().name(SECRET_NAME_2).arn(ARN_2)
                .createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretBinary(Base64.getEncoder().encodeToString(crypter.encrypt(value, ARN_2)))
                .versionStages(Collections.singletonList(label)).versionId(versionId).build();
    }

    /*
     * Secret1 configured by partial arn and present on disk under its full arn, with cloud unavailable and nothing
     * cached. This is a device that rebooted before any download completed.
     */
    private SecretManager secret1OnDiskOnly() throws Exception {
        when(mockDao.getAll()).thenAnswer((i) -> SecretDocument.builder()
                .secrets(new ArrayList<>(Collections.singletonList(loadMockDaoSecretA()))).build());
        lenient().when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);
        return new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
    }

    // Only a name needs the configuration, to reach the regex and then the store fallback
    private SecretManager secret1OnDiskOnlyWithConfiguration() throws Exception {
        getMockSecretsWithPartialArn();
        return secret1OnDiskOnly();
    }

    private software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse getById(SecretManager sm, String id)
            throws GetSecretException {
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(id);
        return sm.getSecret(request);
    }

    @Test
    void GIVEN_full_arn_not_in_cache_WHEN_get_secret_THEN_it_is_served_from_the_local_store(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        // A full arn resolves without consulting the configuration at all
        SecretManager sm = secret1OnDiskOnly();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = getById(sm, ARN_1);

        assertEquals(ARN_1, response.getSecretId());
        assertEquals(SECRET_VERSION_1, response.getVersionId());
    }

    @Test
    void GIVEN_partial_arn_not_in_cache_WHEN_get_secret_THEN_it_is_served_from_the_local_store(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        // Resolved without consulting the configuration: the store load matches the partial arn directly
        SecretManager sm = secret1OnDiskOnly();

        // The store load registers the alias, so resolveArn turns the partial arn into the full one before the read
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = getById(sm, PARTIAL_ARN);

        assertEquals(ARN_1, response.getSecretId());
        assertEquals(SECRET_VERSION_1, response.getVersionId());
    }

    @Test
    void GIVEN_name_not_in_cache_WHEN_get_secret_THEN_it_is_served_from_the_local_store(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        SecretManager sm = secret1OnDiskOnlyWithConfiguration();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = getById(sm, SECRET_NAME_1);

        assertEquals(ARN_1, response.getSecretId());
        assertEquals(SECRET_VERSION_1, response.getVersionId());
    }

    @Test
    void GIVEN_name_not_in_cache_WHEN_validate_secret_THEN_the_arn_is_resolved_from_the_local_store() throws Exception {
        // GIVEN Secret1 configured by partial arn, which has no "-XXXXXX" suffix for the configuration fallback to
        // match, and present on disk under its full arn. This is a device that has not completed a download yet
        getMockSecretsWithPartialArn();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(new ArrayList<>(Arrays.asList(loadMockDaoSecretA()))).build());

        LocalStoreMap mockLocalStoreMap = mock(LocalStoreMap.class);
        when(mockLocalStoreMap.decrypt(any(AWSSecretResponse.class))).thenAnswer(inv -> {
            AWSSecretResponse r = inv.getArgument(0);
            return getMockSecret(r.getName(), r.getArn(), SECRET_DATE_1, null,
                    SECRET_VALUE_BINARY_1, r.getVersionId(), r.getVersionStages());
        });

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, mockLocalStoreMap);

        // WHEN the secret is requested by its friendly name, with nothing cached
        String arn = sm.validateSecretId(SECRET_NAME_1);

        // THEN the stored record supplies the full arn
        assertEquals(ARN_1, arn);
    }

    @Test
    void GIVEN_unconfigured_secret_on_disk_WHEN_validate_secret_by_name_THEN_it_is_not_resolved() throws Exception {
        // GIVEN only Secret1 configured, and a leftover record for Secret2 on disk
        getMockSecretsWithPartialArn();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(new ArrayList<>(Arrays.asList(loadMockDaoSecretB()))).build());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, mock(LocalStoreMap.class));

        // THEN a name the configuration no longer lists stays unresolvable, store record or not
        GetSecretException e = assertThrows(GetSecretException.class, () -> sm.validateSecretId(SECRET_NAME_2));
        assertEquals(404, e.getStatus());
    }

    @Test
    void GIVEN_secret_configured_by_partial_arn_WHEN_refreshed_by_label_THEN_it_is_downloaded() throws Exception {
        // GIVEN Secret1 configured by partial arn with a label, and already on disk under its full arn
        SecretConfiguration configured = SecretConfiguration.builder().arn(PARTIAL_ARN)
                .labels(new ArrayList<>(Arrays.asList(LATEST_LABEL, SECRET_LABEL_1))).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC)
                .withValueChecked(new ArrayList<>(Collections.singletonList(configured)));
        doReturn(config).when(mockKernelClient).getConfig();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(new ArrayList<>(Collections.singletonList(loadMockDaoSecretA()))).build());
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);

        // WHEN the secret is requested by partial arn, with refresh and a label
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(PARTIAL_ARN);
        request.setVersionStage(SECRET_LABEL_1);
        request.setRefresh(true);
        sm.getSecret(request);

        // THEN the refresh is not skipped as unconfigured: by then the request carries the full arn, while the
        // configuration carries the partial one, so the match has to work in both directions
        verify(mockAWSSecretClient).getSecret(awsClientRequestCaptor.capture());
        assertEquals(ARN_1, awsClientRequestCaptor.getValue().secretId());
        assertEquals(SECRET_LABEL_1, awsClientRequestCaptor.getValue().versionStage());
    }

    @Test
    void GIVEN_secret_served_by_partial_arn_WHEN_requested_again_THEN_the_local_store_is_not_read_again(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        SecretManager sm = secret1OnDiskOnly();

        // WHEN the same partial arn is requested twice
        assertEquals(ARN_1, getById(sm, PARTIAL_ARN).getSecretId());
        assertEquals(ARN_1, getById(sm, PARTIAL_ARN).getSecretId());

        // THEN only the first request reads the store: the alias registered on the way past turns the partial arn
        // into the full arn, which is the key the cache is populated under
        verify(mockDao, times(1)).getAll();
    }

    @Test
    void GIVEN_two_records_under_one_partial_arn_WHEN_get_secret_THEN_the_resolved_arn_does_not_change()
            throws Exception {
        // GIVEN Secret1 deleted and recreated, so the store holds two full arns under the one partial arn. save()
        // keeps every record whose arn contains a configured arn, so both suffixes survive.
        String recreatedArn = PARTIAL_ARN + "-9zPqRs";
        AWSSecretResponse recreated = AWSSecretResponse.builder().name(SECRET_NAME_1).arn(recreatedArn)
                .createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretString(Base64.getEncoder()
                        .encodeToString(crypter.encrypt(SECRET_VALUE_2.getBytes(StandardCharsets.UTF_8), recreatedArn)))
                .versionStages(new ArrayList<>(Collections.singletonList(LATEST_LABEL)))
                .versionId(SECRET_VERSION_2).build();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(new ArrayList<>(Arrays.asList(loadMockDaoSecretA(), recreated))).build());
        lenient().when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);

        // THEN the first record loaded owns the alias: a store load fills gaps and never replaces, so the record
        // order on disk cannot decide which secret a partial arn resolves to
        assertEquals(ARN_1, getById(sm, PARTIAL_ARN).getSecretId());
        assertEquals(ARN_1, getById(sm, SECRET_NAME_1).getSecretId());
    }

    @Test
    void GIVEN_cloud_returns_another_secret_WHEN_get_secret_THEN_it_is_not_served_for_the_requested_one(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, GetSecretException.class);
        // GIVEN nothing on disk for the requested secret, and a cloud response that belongs to a different secret
        getMockSecretsWithPartialArn();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretB());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(PARTIAL_ARN);
        request.setRefresh(true);

        // THEN the request fails rather than being answered with the other secret. Taking the arn from the response
        // would hand Secret2 back to a caller that asked for Secret1.
        GetSecretException e = assertThrows(GetSecretException.class, () -> sm.getSecret(request));
        assertEquals(404, e.getStatus());
        verify(mockAWSSecretClient, atLeastOnce()).getSecret(awsClientRequestCaptor.capture());
        assertEquals(PARTIAL_ARN, awsClientRequestCaptor.getValue().secretId());
    }

    @Test
    void GIVEN_a_name_that_looks_like_an_arn_suffix_WHEN_get_secret_by_full_arn_THEN_the_exact_secret_is_served(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        /*
         * GIVEN two secrets whose identifiers collide: Secret1 has full arn ARN_1, and a second secret named
         * "Secret1-74lYJh" has full arn ARN_1 + "-Abc123", whose partial arn is ARN_1 exactly. Secrets Manager
         * allows such a name, so the same string identifies either secret.
         */
        String collidingName = SECRET_NAME_1 + "-74lYJh";
        String collidingArn = ARN_1 + "-Abc123";
        AWSSecretResponse colliding = AWSSecretResponse.builder().name(collidingName).arn(collidingArn)
                .createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretString(Base64.getEncoder()
                        .encodeToString(crypter.encrypt(SECRET_VALUE_3.getBytes(StandardCharsets.UTF_8), collidingArn)))
                .versionStages(new ArrayList<>(Collections.singletonList(LATEST_LABEL)))
                .versionId(SECRET_VERSION_3).build();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(new ArrayList<>(Arrays.asList(loadMockDaoSecretAWithSecretString(), colliding))).build());
        lenient().when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);

        // THEN a request for Secret1's full arn is answered with Secret1, not with the secret whose partial arn it
        // happens to be. Authorization runs on the requested string, so resolving it to the alias would hand the
        // other secret's value to a caller authorized only for this one.
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse response = getById(sm, ARN_1);
        assertEquals(ARN_1, response.getSecretId());
        assertEquals(SECRET_VALUE_1, response.getSecretValue().getSecretString());
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> partialArnAliases(SecretManager sm) throws Exception {
        Field field = SecretManager.class.getDeclaredField("partialArnToArnMap");
        field.setAccessible(true);
        return (Map<String, String>) field.get(sm);
    }

    @Test
    void GIVEN_partial_arn_alias_WHEN_the_secret_is_deconfigured_THEN_the_alias_is_dropped(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        SecretManager sm = secret1OnDiskOnly();
        assertEquals(ARN_1, getById(sm, PARTIAL_ARN).getSecretId());
        assertEquals(ARN_1, partialArnAliases(sm).get(PARTIAL_ARN));

        // WHEN the secret leaves the configuration
        Configuration emptyConfig = new Configuration(new Context());
        emptyConfig.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(new ArrayList<>());
        doReturn(emptyConfig).when(mockKernelClient).getConfig();
        sm.syncFromCloud();

        // THEN the partial arn no longer resolves to it
        assertTrue(partialArnAliases(sm).isEmpty());
    }

    @Test
    void GIVEN_an_alias_for_an_uncached_secret_WHEN_it_is_deconfigured_THEN_the_alias_is_dropped(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretCryptoException.class);
        // GIVEN a secret resolved from the store but never cached, because decrypting it failed. Eviction driven by
        // the cache contents alone would never visit it, so its aliases would stay mapped for good.
        getMockSecretsWithPartialArn();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(new ArrayList<>(Collections.singletonList(loadMockDaoSecretA()))).build());
        LocalStoreMap failingStoreMap = mock(LocalStoreMap.class);
        when(failingStoreMap.decrypt(any(AWSSecretResponse.class))).thenThrow(SecretCryptoException.class);
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, failingStoreMap);
        assertEquals(ARN_1, sm.validateSecretId(SECRET_NAME_1));
        assertEquals(ARN_1, partialArnAliases(sm).get(PARTIAL_ARN));

        Configuration emptyConfig = new Configuration(new Context());
        emptyConfig.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(new ArrayList<>());
        doReturn(emptyConfig).when(mockKernelClient).getConfig();
        sm.syncFromCloud();

        assertTrue(partialArnAliases(sm).isEmpty());
    }

    @Test
    void GIVEN_partial_arn_alias_WHEN_the_cache_is_reloaded_THEN_a_stale_alias_is_dropped(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        SecretManager sm = secret1OnDiskOnly();
        assertEquals(ARN_1, getById(sm, PARTIAL_ARN).getSecretId());

        // WHEN the record is gone from the store and the cache is reloaded from it
        reset(mockDao);
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        sm.reloadCache();

        // THEN the reload starts from nothing, aliases included
        assertTrue(partialArnAliases(sm).isEmpty());
    }

    @Test
    void GIVEN_cached_secret_WHEN_removed_from_configuration_THEN_evicted_from_cache(ExtensionContext context)
            throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        List<AWSSecretResponse> storedSecrets = new ArrayList<>();
        storedSecrets.add(loadMockDaoSecretAWithSecretString());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(storedSecrets).build());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(ARN_1);
        assertEquals(SECRET_VALUE_1, sm.getSecret(request).getSecretValue().getSecretString());

        Configuration emptyConfig = new Configuration(new Context());
        emptyConfig.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC).withValueChecked(new ArrayList<>());
        doReturn(emptyConfig).when(mockKernelClient).getConfig();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        when(mockAWSSecretClient.getSecret(any())).thenThrow(new SecretManagerException("offline"));
        sm.syncFromCloud();

        GetSecretException e = assertThrows(GetSecretException.class, () -> sm.getSecret(request));
        assertEquals(404, e.getStatus());
    }

    @Test
    void GIVEN_label_moved_off_a_version_WHEN_that_label_is_deconfigured_THEN_version_id_not_found(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        ignoreExceptionOfType(context, GetSecretException.class);
        // GIVEN one version carrying both labels, so the cached response claims AWSCURRENT as well as Label2
        configureSecret2WithBothLabels();
        AWSSecretResponse bothLabels = AWSSecretResponse.builder().name(SECRET_NAME_2).arn(ARN_2)
                .createdDate(SECRET_DATE_2.toEpochMilli())
                .encryptedSecretBinary(Base64.getEncoder().encodeToString(crypter.encrypt(SECRET_VALUE_BINARY_1, ARN_2)))
                .versionStages(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2)).versionId(SECRET_VERSION_1).build();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(Collections.singletonList(bothLabels)).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.reloadCache();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest byVersion1 =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        byVersion1.setSecretId(ARN_2);
        byVersion1.setVersionId(SECRET_VERSION_1);
        assertEquals(SECRET_VERSION_1, sm.getSecret(byVersion1).getVersionId());

        // WHEN AWSCURRENT moves to a new version and downloads, while the Label2 refresh keeps failing, the cached
        // version 1 is left still claiming AWSCURRENT even though AWSCURRENT now resolves to version 2
        when(mockAWSSecretClient.getSecret(any())).thenAnswer((i) -> {
            software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest req = i.getArgument(0);
            if (SECRET_LABEL_2.equals(req.versionStage())) {
                throw new SecretManagerException("Label2 unavailable");
            }
            return getMockSecret(SECRET_NAME_2, ARN_2, SECRET_DATE_2, null, SECRET_VALUE_BINARY_2,
                    SECRET_VERSION_2, Collections.singletonList(LATEST_LABEL));
        });
        sm.syncFromCloud();

        // AND Label2 is then removed from the configuration, so version 1 leaves disk
        configureSecret2(Collections.singletonList(LATEST_LABEL));
        when(mockDao.getAll()).thenAnswer((i) -> SecretDocument.builder().secrets(Collections.singletonList(
                diskRecord(LATEST_LABEL, SECRET_VERSION_2, SECRET_VALUE_BINARY_2))).build());
        sm.syncFromCloud();

        // THEN version 1 is no longer served, because no configured label resolves to it any more
        GetSecretException e = assertThrows(GetSecretException.class, () -> sm.getSecret(byVersion1));
        assertEquals(404, e.getStatus());

        // AND the version AWSCURRENT does resolve to is still served
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest current =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        current.setSecretId(ARN_2);
        assertEquals(SECRET_VERSION_2, sm.getSecret(current).getVersionId());
    }

    @Test
    void GIVEN_version_held_by_a_configured_label_WHEN_another_label_is_deconfigured_THEN_version_id_still_found(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        // GIVEN Label3 configured alongside AWSCURRENT and Label2, with nothing cached under Label3
        configureSecret2(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2, "Label3"));
        when(mockDao.getAll()).thenAnswer((i) -> SecretDocument.builder()
                .secrets(Arrays.asList(diskRecord(LATEST_LABEL, SECRET_VERSION_1, SECRET_VALUE_BINARY_1),
                        diskRecord(SECRET_LABEL_2, SECRET_VERSION_3, SECRET_VALUE_BINARY_3))).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.reloadCache();

        // WHEN Label3 is dropped, which reconciles the cache without touching what Label2 points at
        configureSecret2(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2));
        when(mockAWSSecretClient.getSecret(any())).thenThrow(SecretManagerException.class);
        sm.syncFromCloud();

        // THEN the version Label2 still resolves to is not evicted
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest byVersion3 =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        byVersion3.setSecretId(ARN_2);
        byVersion3.setVersionId(SECRET_VERSION_3);
        assertEquals(SECRET_VERSION_3, sm.getSecret(byVersion3).getVersionId());
    }

    @Test
    void GIVEN_cached_secret_WHEN_label_removed_from_configuration_THEN_only_that_label_is_evicted(
            ExtensionContext context) throws Exception {
        ignoreExceptionOfType(context, SecretManagerException.class);
        SecretConfiguration bothLabels = SecretConfiguration.builder().arn(ARN_2)
                .labels(Arrays.asList(LATEST_LABEL, SECRET_LABEL_2)).build();
        Configuration config = new Configuration(new Context());
        config.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC)
                .withValueChecked(Collections.singletonList(bothLabels));
        doReturn(config).when(mockKernelClient).getConfig();
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretB());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest removedLabelRequest =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        removedLabelRequest.setSecretId(ARN_2);
        removedLabelRequest.setVersionStage(SECRET_LABEL_2);
        assertArrayEquals(SECRET_VALUE_BINARY_2,
                sm.getSecret(removedLabelRequest).getSecretValue().getSecretBinary());

        // Cloud unavailable, store empty
        SecretConfiguration oneLabel = SecretConfiguration.builder().arn(ARN_2)
                .labels(Collections.singletonList(LATEST_LABEL)).build();
        Configuration newConfig = new Configuration(new Context());
        newConfig.lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC)
                .withValueChecked(Collections.singletonList(oneLabel));
        doReturn(newConfig).when(mockKernelClient).getConfig();
        reset(mockAWSSecretClient);
        when(mockAWSSecretClient.getSecret(any())).thenThrow(new SecretManagerException("offline"));
        sm.syncFromCloud();

        GetSecretException e = assertThrows(GetSecretException.class, () -> sm.getSecret(removedLabelRequest));
        assertEquals(404, e.getStatus());

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest keptLabelRequest =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        keptLabelRequest.setSecretId(ARN_2);
        keptLabelRequest.setVersionStage(LATEST_LABEL);
        assertArrayEquals(SECRET_VALUE_BINARY_2,
                sm.getSecret(keptLabelRequest).getSecretValue().getSecretBinary());
    }

    @Test
    void GIVEN_secret_manager_WHEN_constructed_THEN_both_cache_maps_are_concurrent() throws Exception {
        // Asserts the map type directly. A thread race test here could not fail: getSecret catches a 404 and
        // refetches from the mocked cloud client, so a torn or lost read is repaired before any assertion sees it.
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        for (String fieldName : Arrays.asList("cache", "nameToArnMap")) {
            Field field = SecretManager.class.getDeclaredField(fieldName);
            field.setAccessible(true);
            assertTrue(field.get(sm) instanceof ConcurrentMap, fieldName + " must be a ConcurrentMap");
        }
    }

    @Test
    void GIVEN_stored_secret_missing_arn_or_name_WHEN_cache_reloaded_THEN_records_skipped_and_others_load()
            throws Exception {
        // A record whose "name" or "arn" property is absent from the store deserializes with a null field: Lombok's
        // @NonNull only guards the setter, which Jackson never calls for an absent property. The no-args constructor
        // reproduces that state. A null cache key would be rejected by the map, so the record has to be skipped.
        AWSSecretResponse noName = new AWSSecretResponse();
        noName.setArn(ARN_1);
        noName.setVersionId(SECRET_VERSION_1);
        noName.setVersionStages(Collections.singletonList(LATEST_LABEL));
        noName.setCreatedDate(SECRET_DATE_1.toEpochMilli());
        noName.setEncryptedSecretString(ENCRYPTED_SECRET_1);
        AWSSecretResponse noArn = new AWSSecretResponse();
        noArn.setName(SECRET_NAME_1);
        noArn.setVersionId(SECRET_VERSION_1);
        noArn.setVersionStages(Collections.singletonList(LATEST_LABEL));
        noArn.setCreatedDate(SECRET_DATE_1.toEpochMilli());
        noArn.setEncryptedSecretString(ENCRYPTED_SECRET_1);
        when(mockDao.getAll()).thenReturn(SecretDocument.builder()
                .secrets(Arrays.asList(noName, noArn, loadMockDaoSecretB())).build());

        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        assertDoesNotThrow(sm::reloadCache);

        // The well formed record either side of them still loads
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(SECRET_NAME_2);
        assertEquals(SECRET_VERSION_2, sm.getSecret(request).getVersionId());
    }

    @Test
    void GIVEN_secret_held_under_full_arn_WHEN_requested_by_partial_arn_THEN_it_is_served() throws Exception {
        // Downloaded under its full arn, which is how every cache key is built
        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(PARTIAL_ARN);

        assertEquals(ARN_1, sm.getSecret(request).getSecretId());
    }

    @Test
    void GIVEN_secret_not_yet_cached_WHEN_first_request_by_partial_arn_THEN_it_is_served() throws Exception {
        // Nothing synced and nothing on disk, so this request is the one that triggers the download. The alias is
        // registered by that download, so the arn has to be resolved again before the retry reads the cache.
        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(PARTIAL_ARN);

        // The first request must succeed, not the second
        assertEquals(ARN_1, sm.getSecret(request).getSecretId());
    }

    @Test
    void GIVEN_partial_arn_already_resolves_WHEN_requested_again_THEN_no_cloud_call_is_made() throws Exception {
        loadMockSecrets();
        when(mockAWSSecretClient.getSecret(any())).thenReturn(getMockSecretA());
        when(mockDao.getAll()).thenReturn(SecretDocument.builder().secrets(new ArrayList<>()).build());
        SecretManager sm = new SecretManager(mockAWSSecretClient, mockDao, mockKernelClient, localStoreMap);
        sm.syncFromCloud();
        clearInvocations(mockAWSSecretClient);

        software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest();
        request.setSecretId(PARTIAL_ARN);
        assertEquals(ARN_1, sm.getSecret(request).getSecretId());

        // Resolving through the alias must hit the cache, not pay for a download on every request
        verify(mockAWSSecretClient, never()).getSecret(any());
    }
}
