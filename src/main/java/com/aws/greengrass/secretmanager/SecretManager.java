/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.aws.greengrass.secretmanager;

import com.aws.greengrass.config.Topic;
import com.aws.greengrass.logging.api.Logger;
import com.aws.greengrass.logging.impl.LogManager;
import com.aws.greengrass.secretmanager.exception.SecretCryptoException;
import com.aws.greengrass.secretmanager.exception.SecretManagerException;
import com.aws.greengrass.secretmanager.exception.v1.GetSecretException;
import com.aws.greengrass.secretmanager.kernel.KernelClient;
import com.aws.greengrass.secretmanager.model.AWSSecretResponse;
import com.aws.greengrass.secretmanager.model.SecretConfiguration;
import com.aws.greengrass.secretmanager.model.SecretDocument;
import com.aws.greengrass.secretmanager.store.FileSecretStore;
import com.aws.greengrass.secretmanager.store.SecretStore;
import com.aws.greengrass.util.Coerce;
import com.aws.greengrass.util.Utils;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import software.amazon.awssdk.aws.greengrass.model.SecretValue;
import software.amazon.awssdk.crt.io.Uri;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import javax.inject.Inject;

import static com.aws.greengrass.componentmanager.KernelConfigResolver.CONFIGURATION_CONFIG_KEY;
import static com.aws.greengrass.secretmanager.SecretManagerService.SECRETS_TOPIC;

/**
 * Class which holds the business logic for secret management. This class always holds a copy of actual AWS secrets
 * response in memory to serve requests. Since v1 and v2 IPC models are different this class directly translates the AWS
 * responses in memory to v1/v2 models as part of IPC requests. Secrets are stored encrypted for availability across
 * restarts. In memory copy is always plain text.
 */
public class SecretManager {
    private static final String LATEST_LABEL = "AWSCURRENT";
    public static final String VALID_SECRET_ARN_PATTERN =
            "arn:([^:]+):secretsmanager:[a-z0-9\\-]+:[0-9]{12}:secret:([a-zA-Z0-9\\\\]+/)*"
                    + "[a-zA-Z0-9/_+=,.@\\-]+(-[a-zA-Z0-9]+)?";
    // Group 1 is the arn without the six character suffix Secrets Manager appends
    private static final Pattern SECRET_ARN_WITH_SUFFIX = Pattern.compile("(.*:secret:.+)-[A-Za-z0-9]{6}");
    private static final String secretNotFoundErr = "Secret not found ";
    private static final String secretNotConfiguredErr = "Secret not configured ";
    private static final String IPC_REQUEST_REFRESH_FIELD = "refresh";
    private final Logger logger = LogManager.getLogger(SecretManager.class);
    // Cache which holds aws secrets result. Concurrent because reads do not take cacheLockObject, so a plain
    // HashMap could be read while a writer is restructuring it
    private final Map<String, GetSecretValueResponse> cache = new ConcurrentHashMap<>();
    private final Map<String, String> nameToArnMap = new ConcurrentHashMap<>();
    // Kept apart from nameToArnMap so an arn alias can never collide with some other secret's friendly name
    private final Map<String, String> partialArnToArnMap = new ConcurrentHashMap<>();

    private final AWSSecretClient secretClient;
    private final SecretStore<SecretDocument, AWSSecretResponse> secretStore;
    private final LocalStoreMap localStoreMap;
    private final KernelClient kernelClient;
    private static final ObjectMapper OBJECT_MAPPER =
            new ObjectMapper().configure(MapperFeature.ACCEPT_CASE_INSENSITIVE_PROPERTIES, true);

    private final Object syncFromCloudLockObject = new Object();
    private final Object cacheLockObject = new Object();
    private List<SecretConfiguration> secretConfiguration = new ArrayList<>();

    /**
     * Constructor.
     *
     * @param secretClient client for aws secrets.
     * @param dao          dao for persistent store.
     */
    @Inject
    SecretManager(AWSSecretClient secretClient, FileSecretStore dao, KernelClient kernelClient, LocalStoreMap map) {
        this.secretStore = dao;
        this.secretClient = secretClient;
        this.localStoreMap = map;
        this.kernelClient = kernelClient;
        this.secretConfiguration = new ArrayList<>();
    }

    private List<SecretConfiguration> getSecretConfiguration() {
        Topic secretParam =
                this.kernelClient.getConfig().lookupTopics("services", SecretManagerService.SECRET_MANAGER_SERVICE_NAME)
                        .lookup(CONFIGURATION_CONFIG_KEY, SECRETS_TOPIC);
        try {
            List<SecretConfiguration> configuredSecrets =
                    OBJECT_MAPPER.convertValue(secretParam.toPOJO(), new TypeReference<List<SecretConfiguration>>() {
                    });
            if (!Objects.isNull(configuredSecrets)) {
                configuredSecrets.forEach((secret) -> {
                    if (secret.getLabels() == null) {
                        secret.setLabels(Collections.singletonList(LATEST_LABEL));
                    }
                    if (!secret.getLabels().contains(LATEST_LABEL)) {
                        secret.getLabels().add(LATEST_LABEL);
                    }
                });
                return configuredSecrets;
            }
            logger.atError().kv("secrets", secretParam.toString()).log("Unable to parse secrets configured");
        } catch (IllegalArgumentException e) {
            logger.atError().kv("node", secretParam.getFullName()).kv("value", secretParam).setCause(e)
                    .log("Unable to parse secrets configured");
        }
        return new ArrayList<>();
    }

    /*
     * Normalize a secret configuration list into an arn -> set-of-labels map for comparison. Using a map of sets makes
     * the equality check independent of the order secrets appear in the config and the order (or duplication) of
     * labels within a secret, while still treating any add/remove of an arn or a label as a change. This mirrors what
     * syncWithConfig/save act on (arn + label), so the sync/reload path runs exactly when the persisted set changes.
     */
    private static Map<String, Set<String>> toArnLabelMap(List<SecretConfiguration> config) {
        Map<String, Set<String>> arnToLabels = new HashMap<>();
        for (SecretConfiguration secret : config) {
            Set<String> labels =
                    secret.getLabels() == null ? new HashSet<>() : new HashSet<>(secret.getLabels());
            arnToLabels.computeIfAbsent(secret.getArn(), k -> new HashSet<>()).addAll(labels);
        }
        return arnToLabels;
    }

    /**
     * When the component is installed, it firsts cleans up/syncs the existing local secrets as per the component
     * configuration. It then tries to download latest secret from cloud for each configured secret-label. It then
     * updates the local store with that secret and refreshes the cache. A secret that cannot be downloaded is
     * logged and skipped, so one unreachable secret does not stop the rest.
     */
    public void syncFromCloud() {
        synchronized (syncFromCloudLockObject) {
            List<SecretConfiguration> latestConfig = getSecretConfiguration();
            // Reconcile the local store and cache when the configuration changes, and always when it is empty: an
            // empty config with stale secrets still on disk must trigger a wipe. Empty-config reconcile is cheap
            // (nothing to decrypt, and save is a no-op unless there is stale data to remove). Periodic syncs with an
            // unchanged, non-empty config skip this and just refresh the latest secret from cloud below.
            if (Utils.isEmpty(latestConfig)
                    || !toArnLabelMap(latestConfig).equals(toArnLabelMap(this.secretConfiguration))) {
                this.secretConfiguration = latestConfig;
                localStoreMap.syncWithConfig(this.secretConfiguration);
                evictUnconfiguredFromCache(this.secretConfiguration);
            }

            for (SecretConfiguration configuredSecret : this.secretConfiguration) {
                String arn = configuredSecret.getArn();
                if (!isSecretIdArn(arn)) {
                    logger.atWarn().kv("Secret ", arn).log("Skipping invalid secret arn configured");
                    continue;
                }
                configuredSecret.getLabels().forEach((label) -> {
                    // Download latest secret from cloud for each configured label
                    refreshSecretFromCloud(arn, label);
                });
            }
        }
    }

    /**
     * Clear the cache and load every secret in the local store into it. Called only from the service thread during
     * startup; a configuration change reconciles the cache instead, and a cache miss loads one secret on demand.
     *
     * @throws SecretManagerException when there are issues reading from disk
     */
    public void reloadCache() throws SecretManagerException {
        synchronized (cacheLockObject) {
            clearCache();
            logger.atDebug("load-secret-local-store").log();
            loadAllSecretsFromLocalStore();
        }
    }


    /**
     * Load a single secret's entries from the local store into the in-memory cache, decrypting only that secret
     * instead of reloading and decrypting the entire store. Best-effort: a missing entry or decrypt failure leaves
     * the cache unchanged and the caller falls through to its normal not-found handling. Only the requested arn is
     * touched, so existing cache entries for other secrets are preserved (no full clear).
     *
     * @param arn arn of the secret to load
     * @return true when the store held at least one record for this arn, whether or not it decrypted
     * @throws SecretManagerException secret manager exception
     */
    private boolean loadSecretFromLocalStore(String arn) throws SecretManagerException {
        synchronized (cacheLockObject) {
            List<AWSSecretResponse> secrets = secretStore.getAll().getSecrets();
            if (Utils.isEmpty(secrets) || Utils.isEmpty(arn)) {
                return false;
            }
            boolean loaded = false;
            for (AWSSecretResponse secretResult : secrets) {
                if (!isArnMatch(secretResult.getArn(), arn)) {
                    continue;
                }
                // Do not break: a single arn can have multiple stored records (one per label/version),
                // and all of them must be loaded so every cache key for the secret is populated.
                loadCache(secretResult);
                loaded = true;
            }
            return loaded;
        }
    }

    private void loadAllSecretsFromLocalStore() throws SecretManagerException {
        synchronized (cacheLockObject) {
            List<AWSSecretResponse> secrets = secretStore.getAll().getSecrets();
            if (Utils.isEmpty(secrets)) {
                return;
            }
            for (AWSSecretResponse secretResult : secrets) {
                loadCache(secretResult);
            }
        }
    }

    /*
     * Match a stored secret's full ARN against a requested secret id. A requested id is a match when it is the
     * full ARN, or a partial ARN: the full ARN minus the trailing "-<6 chars>" suffix that Secrets Manager appends.
     * The "-" guard prevents a partial ARN from matching a longer, unrelated secret name with the same prefix.
     */
    private boolean isArnMatch(String storedArn, String requestedArn) {
        return storedArn.equals(requestedArn) || storedArn.startsWith(requestedArn + "-");
    }

    private void clearCache() {
        synchronized (cacheLockObject) {
            logger.atDebug("clear-local-secret-cache").log();
            nameToArnMap.clear();
            partialArnToArnMap.clear();
            cache.clear();
        }
    }

    /*
     * Drops only, so anything newly configured is decrypted lazily on first read. A label the configuration no
     * longer lists loses its key, a version no configured label resolves to loses its version id key, and an arn
     * gone entirely loses its name mapping. Which version a label resolves to is read back from the cache rather
     * than from the stages this response carried, because a label can have moved to a newer version since.
     */
    private void evictUnconfiguredFromCache(List<SecretConfiguration> config) {
        synchronized (cacheLockObject) {
            Map<String, Set<String>> configuredArnToLabels = toArnLabelMap(config);
            // Aliases go by the configuration, not by the cache: findArnInLocalStore registers a name and a partial
            // arn for a secret that has no cache entry yet, which the loop below never visits
            nameToArnMap.values().removeIf((arn) -> isUnconfigured(arn, configuredArnToLabels.keySet()));
            partialArnToArnMap.values().removeIf((arn) -> isUnconfigured(arn, configuredArnToLabels.keySet()));
            // values() repeats each response under several keys, so dedupe
            for (GetSecretValueResponse secret : new HashSet<>(cache.values())) {
                Set<String> configuredLabels = configuredArnToLabels.entrySet().stream()
                        .filter((entry) -> isArnMatch(secret.arn(), entry.getKey()))
                        .flatMap((entry) -> entry.getValue().stream()).collect(Collectors.toSet());
                secret.versionStages().stream().filter((label) -> !configuredLabels.contains(label))
                        .forEach((label) -> cache.remove(secret.arn() + label));
                if (configuredLabels.stream().noneMatch((label) -> {
                    GetSecretValueResponse atLabel = cache.get(secret.arn() + label);
                    return atLabel != null && Objects.equals(atLabel.versionId(), secret.versionId());
                })) {
                    cache.remove(secret.arn() + secret.versionId());
                    cache.remove(secret.arn(), secret);
                }
                if (configuredLabels.isEmpty()) {
                    logger.atDebug("evict-local-secret").kv("secret", secret.arn()).log();
                }
            }
        }
    }

    private boolean isUnconfigured(String arn, Set<String> configuredArns) {
        return configuredArns.stream().noneMatch((configuredArn) -> isArnMatch(arn, configuredArn));
    }

    /*
    * Cache holds multiple references of the secret with different keys for fast lookup
    * Keys are concatenated with no separator. Secret with arn1, version V1, labels L1 and L2 is 4 entries:
    * arn1 -> secret1
    * arn1V1 -> secret2
    * arn1L1 -> secret3
    * arn1L2 -> secret4
    */
    private void loadCache(AWSSecretResponse awsSecretResponse) {
        // Either field missing would be a null key, which a concurrent map rejects
        if (Utils.isEmpty(awsSecretResponse.getArn()) || Utils.isEmpty(awsSecretResponse.getName())) {
            logger.atWarn("skip-malformed-stored-secret").kv("arn", awsSecretResponse.getArn())
                    .kv("name", awsSecretResponse.getName()).log("Skipping stored secret with no arn or name");
            return;
        }
        synchronized (cacheLockObject) {
            registerSecretAliasesIfAbsent(awsSecretResponse.getName(), awsSecretResponse.getArn());
            GetSecretValueResponse decryptedResponse;
            try {
                decryptedResponse = localStoreMap.decrypt(awsSecretResponse);
            } catch (SecretCryptoException e) {
                // This should never happen ideally
                logger.atError().kv("secret", awsSecretResponse.getArn()).cause(e).log("Unable to decrypt secret, "
                        + "skip loading in cache");
                return;
            }
            // Never over a fresher cached entry
            putSecretInCacheIfAbsent(decryptedResponse.arn(), decryptedResponse.versionId(), decryptedResponse);
        }
    }

    /*
    In case device is offline or device security service is unavailable, refreshSecretFromCloud will catch the
    exception, log the error and continue. The expectation is that the device may come online or device security
    service becomes available eventually. If refreshSecretFromCloud is being called in a loop then the loop should not
    exit entirely.
     */
    private String refreshSecretFromCloud(String arn, String versionStage) {
        String versionLabel = Utils.isEmpty(versionStage) ? LATEST_LABEL : versionStage;
        boolean isSecretLabelConfigured = getSecretConfiguration().stream().anyMatch(
                (secret) -> arnsMatchEitherWay(arn, secret.getArn()) && secret.getLabels().contains(versionStage));
        // If the requested secret is not  configured, then do not download.
        if (!Utils.isEmpty(versionStage) && !isSecretLabelConfigured) {
            logger.atWarn().kv("secret", arn).kv("versionStage", versionStage).log("Not downloading the secret from "
                    + "cloud as it is not configured.");
            return resolveArn(arn);
        }
        GetSecretValueRequest request =
                GetSecretValueRequest.builder().secretId(arn).versionStage(versionLabel).build();
        try {
            GetSecretValueResponse response = secretClient.getSecret(request);
            logger.atDebug().kv("secret", arn).kv("versionStage", versionStage).log("Downloaded secret from cloud");
            localStoreMap.updateWithSecret(response, getSecretConfiguration());
            /*
            Always update the in-memory cache as saving to disk may fail due to a slow TPM but that should not fail
            a get secret IPC request
             */
            // Under the lock so the keys one secret spans publish as a group, and so this cannot race an eviction
            synchronized (cacheLockObject) {
                registerSecretAliases(response.name(), response.arn());
                this.putSecretInCache(response);
            }
        } catch (SecretManagerException e) {
            logger.atError().kv("secret", arn).kv("versionStage", versionStage).cause(e)
                    .log("Unable to refresh secret from cloud. Local store will not be updated");
        }
        /*
         * Resolved through the alias map rather than from the response, so a response for some other secret cannot
         * redirect this request to it. A download registers the alias only for its own arn, so this returns the
         * full arn when the download was for this secret and the requested id unchanged otherwise.
         */
        return resolveArn(arn);
    }

    private void putSecretInCache(String secretArn, String versionId, GetSecretValueResponse secret) {
        cache.put(secretArn, secret);
        cache.put(secretArn + versionId, secret);
        for (String label : secret.versionStages()) {
            cache.put(secretArn + label, secret);
        }
    }

    private void putSecretInCache(GetSecretValueResponse secret) {
        putSecretInCache(secret.arn(), secret.versionId(), secret);
    }

    // Fills gaps, never replaces
    private void putSecretInCacheIfAbsent(String secretArn, String versionId, GetSecretValueResponse secret) {
        cache.putIfAbsent(secretArn, secret);
        cache.putIfAbsent(secretArn + versionId, secret);
        for (String label : secret.versionStages()) {
            cache.putIfAbsent(secretArn + label, secret);
        }
    }

    // Both the friendly name and the partial arn resolve to the full arn
    private void registerSecretAliases(String name, String arn) {
        nameToArnMap.put(name, arn);
        registerPartialArnAlias(arn, false);
    }

    /*
     * Fills gaps, never replaces, like putSecretInCacheIfAbsent. The store can hold two full arns under one partial
     * arn, since save() keeps every record whose arn contains a configured arn, so a secret deleted and recreated
     * leaves both suffixes behind. Replacing from disk would let store order decide which one a partial arn
     * resolves to, and let it change between requests. Only a download replaces an alias.
     */
    private void registerSecretAliasesIfAbsent(String name, String arn) {
        nameToArnMap.putIfAbsent(name, arn);
        registerPartialArnAlias(arn, true);
    }

    /*
     * An alias must never be able to name a different secret. Secrets Manager always appends "-" plus six
     * characters, so every full arn is suffix shaped, and an alias that is itself suffix shaped could therefore be
     * some other secret's full arn: a secret named "Secret1-74lYJh" has a partial arn equal to the full arn of a
     * secret named "Secret1". Resolving that would hand one secret's value to a caller authorized for the other,
     * since authorization runs on the requested string. Such a secret keeps the reach it had before aliases
     * existed, by full arn and by name, and only its partial arn is given up.
     */
    private void registerPartialArnAlias(String arn, boolean onlyIfAbsent) {
        Optional<String> alias = partialArn(arn);
        if (!alias.isPresent() || partialArn(alias.get()).isPresent()) {
            return;
        }
        if (onlyIfAbsent) {
            partialArnToArnMap.putIfAbsent(alias.get(), arn);
        } else {
            partialArnToArnMap.put(alias.get(), arn);
        }
    }

    // The arn without the suffix Secrets Manager appends, when it has one
    private Optional<String> partialArn(String arn) {
        Matcher matcher = SECRET_ARN_WITH_SUFFIX.matcher(arn);
        return matcher.matches() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    /*
     * Either side may carry the suffix: the requested arn is resolved to the full arn before a download, while the
     * configuration may list the partial one, and a request by partial arn with no alias yet is compared against a
     * configuration that may list the full one.
     */
    private boolean arnsMatchEitherWay(String requestedArn, String configuredArn) {
        return isArnMatch(requestedArn, configuredArn) || isArnMatch(configuredArn, requestedArn);
    }

    /*
     * Resolve a secret name against the local store, for a start that has not completed a download yet. The regex
     * above cannot match a secret configured by partial arn, since a partial arn carries no "-XXXXXX" suffix, so
     * without this a name stays unresolvable until a download fills the aliases. The stored record keeps name and
     * arn in plaintext, so this costs a read and no decryption. Only a configured secret resolves, so a record the
     * configuration no longer lists cannot be served. The aliases are registered on the way past, so a later
     * request for the same secret resolves from the map instead of reading the store again.
     */
    private String findArnInLocalStore(String secretName) {
        try {
            List<AWSSecretResponse> secrets = secretStore.getAll().getSecrets();
            if (Utils.isEmpty(secrets)) {
                return null;
            }
            List<SecretConfiguration> configuredSecrets = getSecretConfiguration();
            for (AWSSecretResponse stored : secrets) {
                final String storedArn = stored.getArn();
                if (!secretName.equals(stored.getName()) || Utils.isEmpty(storedArn)) {
                    continue;
                }
                if (configuredSecrets.stream().anyMatch((config) -> isArnMatch(storedArn, config.getArn()))) {
                    synchronized (cacheLockObject) {
                        registerSecretAliasesIfAbsent(stored.getName(), storedArn);
                    }
                    return storedArn;
                }
            }
        } catch (SecretManagerException e) {
            logger.atWarn().kv("secret", secretName).setCause(e)
                    .log("Unable to read the local store while resolving a secret name");
        }
        return null;
    }

    // The full arn for a requested id, or the id unchanged when nothing maps it
    private String resolveArn(String requestedId) {
        String byPartialArn = partialArnToArnMap.get(requestedId);
        return byPartialArn == null ? requestedId : byPartialArn;
    }

    /*
     * Debug, not error: a miss here is a normal step on the way to the local store or to cloud, so a request that
     * then succeeds would otherwise log an error first. The IPC layer logs at error if the request really fails.
     */
    private GetSecretValueResponse getSecretFromCache(String secretId, String arn, String versionId,
                                                      String versionStage) throws GetSecretException {
        // Single lookup per key: a concurrent eviction must surface as a 404, never as a null
        if (!Utils.isEmpty(versionId)) {
            GetSecretValueResponse secret = cache.get(arn + versionId);
            if (secret == null) {
                String errorStr = "Version Id " + versionId + " not found for secret " + secretId;
                logger.atDebug().kv("secretId", secretId).log(errorStr);
                throw new GetSecretException(404, errorStr);
            }
            return secret;
        }

        if (!Utils.isEmpty(versionStage)) {
            GetSecretValueResponse secret = cache.get(arn + versionStage);
            if (secret == null) {
                String errorStr = "Version stage " + versionStage + " not found for secret " + secretId;
                logger.atDebug().kv("secretId", secretId).log(errorStr);
                throw new GetSecretException(404, errorStr);
            }
            return secret;
        }
        // If none of the label and version are specified then return LATEST_LABEL
        GetSecretValueResponse secret = cache.get(arn + LATEST_LABEL);
        if (secret == null) {
            logger.atDebug().kv("secretId", secretId).log(secretNotFoundErr);
            throw new GetSecretException(404, secretNotFoundErr + secretId);
        }
        return secret;
    }

    // Cache first, then the local store
    private GetSecretValueResponse getSecretFromCacheOrLocalStore(String secretId, String arn, String versionId,
                                                                  String versionStage) throws GetSecretException {
        try {
            return getSecretFromCache(secretId, arn, versionId, versionStage);
        } catch (GetSecretException e) {
            try {
                if (!loadSecretFromLocalStore(arn)) {
                    // Nothing on disk either
                    throw e;
                }
            } catch (SecretManagerException storeException) {
                logger.atWarn().kv("secretId", secretId).setCause(storeException)
                        .log("Unable to load secret from the local store");
                throw e;
            }
            return getSecretFromCache(secretId, arn, versionId, versionStage);
        }
    }

    private GetSecretValueResponse getSecret(String secretId, String versionId, String versionStage,
                                             boolean refreshSecret) throws GetSecretException {
        logger.atDebug().kv("secretId", secretId).kv("versionId", versionId).kv("versionStage", versionStage)
                .log("get-secret");

        // Both are optional
        if (!Utils.isEmpty(versionId) && !Utils.isEmpty(versionStage)) {
            logger.atError().kv("secretId", secretId).kv("versionId", versionId).kv("versionStage", versionStage)
                    .log("Both secret version and id are set");
            throw new GetSecretException(400, "Both versionId and Stage are set in the request");
        }

        /*
        If refresh is set to true, try fetching the secret from cloud. This will update the local store and cache as
        well. Refresh secrets by label only. If refreshing the secret fails for any reason, we fall back to local
        store.
         */
        // Authorization uses the requested id, so resolve the alias only for the lookups below
        String arn = resolveArn(validateSecretId(secretId));
        try {
            if (refreshSecret && Utils.isEmpty(versionId)) {
                arn = refreshSecretFromCloud(arn, versionStage);
            }
            return getSecretFromCacheOrLocalStore(secretId, arn, versionId, versionStage);
        } catch (GetSecretException ex) {
            // Any 404, not just a label miss: the startup sync is asynchronous now, so a request for a version id
            // can arrive before the download and still has to be able to reach cloud
            if (ex.getStatus() == 404) {
                logger.atDebug().kv("secretId", secretId).kv("label", versionStage).kv("version", versionId)
                        .log("Secret not found on disk. Trying to fetch from cloud");
                arn = refreshSecretFromCloud(arn, versionStage);
            } else {
                throw ex;
            }
        }
        return getSecretFromCache(secretId, arn, versionId, versionStage);
    }

    /**
     * Get v1 style secret, to support lambdas using v1 SDK to get secrets.
     * @param request       v1 sdk request from lambda to get secret
     * @return secret       v1 sdk response containing secret and metadata
     * @throws GetSecretException    when there is any issue accessing secret
     */
    public com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult
        getSecret(com.aws.greengrass.secretmanager.model.v1.GetSecretValueRequest request) throws GetSecretException {
        GetSecretValueResponse secretResponse =
                getSecret(request.getSecretId(), request.getVersionId(), request.getVersionStage(), false);
            return translateModeltov1(secretResponse);
    }

    /**
     * Get a secret for IPC, from the in-memory cache, else the local store, else cloud.
     * @param request IPC request from kernel to get secret
     * @return secret IPC response containing secret and metadata
     * @throws GetSecretException when there is any issue accessing secret
     */
    public software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse
    getSecret(software.amazon.awssdk.aws.greengrass.model.GetSecretValueRequest request)
            throws GetSecretException {
        boolean refreshField = false;
        boolean isRefreshFieldSupported = Arrays.stream(request.getClass().getDeclaredFields())
                .anyMatch(((x) -> x.getName().equals(IPC_REQUEST_REFRESH_FIELD)));
        if (isRefreshFieldSupported) {
            refreshField = Coerce.toBoolean(request.isRefresh());
        }
        GetSecretValueResponse secretResponse =
                getSecret(request.getSecretId(), request.getVersionId(), request.getVersionStage(), refreshField);
            return translateModeltoIpc(secretResponse);
    }

    private boolean isSecretPresentInCache(String arn) {
        return cache.containsKey(arn);
    }

    /**
     * Return secret arn given secretId. If secret name is provided, then return its mapped arn.
     *
     * @param secretId secret name or arn
     * @return secret arn
     * @throws GetSecretException when secret is not found
     */
    public String validateSecretId(String secretId) throws GetSecretException {
        if (Utils.isEmpty(secretId)) {
            throw new GetSecretException(400, "SecretId absent in the request");
        }
        String arn = getArnFromCache(secretId);
        // Keyed by the resolved arn, since that is what the cache uses. Without this a request by partial arn
        // never finds its cache entry, so it reads and decrypts the store again on every request. The requested id
        // is still what gets returned, so authorization sees what the caller asked for.
        String resolvedArn = resolveArn(arn);
        if (!isSecretPresentInCache(resolvedArn)) {
            try {
                loadSecretFromLocalStore(resolvedArn);
            } catch (SecretManagerException e) {
                logger.atWarn().setCause(e).log("Unable to load secrets from cache");
            }
        }
        return arn;
    }

    private boolean isSecretIdArn(final String secretId) {
        return Pattern.matches(VALID_SECRET_ARN_PATTERN, secretId);
    }

    private boolean doesSecretNameMatchWithConfiguredArn(String secretName, String secretArn) {
        String regex = ".*:secret:" + Pattern.quote(secretName) + "-[A-Za-z0-9]{6}(?::[A-Za-z0-9/_+=.@-]+)?$";
        Pattern pattern = Pattern.compile(regex);
        return pattern.matcher(secretArn).matches();
    }

    // TODO: add validation for labels
    private String getArnFromCache(final String secretId) throws GetSecretException {
        String arn = secretId;
        if (!isSecretIdArn(secretId)) {
            arn = nameToArnMap.get(secretId);
        }

        /*
        In case device was offline or security service was unavailable during the initial sync, nameToArnMap
        is empty and if GetSecret IPC is invoked using a secret name with refresh, we fail.
        Fix: try to lookup the secret ARN using the requested secret name in configured secrets.
         */
        if (Utils.isEmpty(arn)) {
            Optional<SecretConfiguration> matchedSecretConfig = getSecretConfiguration().stream()
                    .filter(config -> doesSecretNameMatchWithConfiguredArn(secretId, config.getArn()))
                    .findFirst();
            if (matchedSecretConfig.isPresent()) {
                return matchedSecretConfig.get().getArn();
            }
            String storedArn = findArnInLocalStore(secretId);
            if (!Utils.isEmpty(storedArn)) {
                return storedArn;
            }
            throw new GetSecretException(404, secretNotConfiguredErr + secretId);
        }
        return arn;
    }

    private com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult
        translateModeltov1(GetSecretValueResponse response) {
        if (response.secretBinary() != null) {
            return com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult
                    .builder()
                    .arn(response.arn())
                    .name(response.name())
                    .secretString(null)
                    .secretBinary(ByteBuffer.wrap(response.secretBinary().asByteArray()))
                    .versionId(response.versionId())
                    .versionStages(response.versionStages())
                    .createdDate(Date.from(response.createdDate()))
                    .build();
        }
        return com.aws.greengrass.secretmanager.model.v1.GetSecretValueResult
                .builder()
                .arn(response.arn())
                .name(response.name())
                .secretString(response.secretString())
                .secretBinary(null)
                .versionId(response.versionId())
                .versionStages(response.versionStages())
                .createdDate(Date.from(response.createdDate()))
                .build();
    }

    private software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse translateModeltoIpc(
            GetSecretValueResponse response) {
        software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse ipcResponse =
                new software.amazon.awssdk.aws.greengrass.model.GetSecretValueResponse();
        SecretValue secretValue = new SecretValue();
        if (response.secretBinary() != null) {
            secretValue.setSecretBinary(response.secretBinary().asByteArray());
        } else {
            secretValue.setSecretString(response.secretString());
        }
        ipcResponse.setSecretId(response.arn());
        ipcResponse.setSecretValue(secretValue);
        ipcResponse.setVersionId(response.versionId());
        ipcResponse.setVersionStage(response.versionStages());
        return ipcResponse;
    }
}
