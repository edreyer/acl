# Releasing

Releases go to Maven Central through the [Central Portal](https://central.sonatype.com), using the `com.gradleup.nmcp` plugin.

## Release

1. On `main`, with a clean working tree, check that `version` in `build.gradle.kts`, the version in `README.md` and the date in `CHANGELOG.md` are right.
2. Build and test:

   ```bash
   ./gradlew clean build publishToMavenLocal
   ```

3. Tag it:

   ```bash
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

4. Publish. If the upload validates, Central releases it automatically:

   ```bash
   ./gradlew publishAggregationToCentralPortal
   ```

To try it without releasing, add `-PcentralPortalPublishingType=USER_MANAGED`, then release or drop the upload under [Deployments](https://central.sonatype.com/publishing/deployments). To look at the signed files without uploading, run `./gradlew nmcpZipAggregation` and open `build/nmcp/zip/aggregation.zip`.

## One-time setup

Put a [Portal user token](https://central.sonatype.org/publish/generate-portal-token/) and your [GPG key](https://central.sonatype.org/publish/requirements/gpg/) in `~/.gradle/gradle.properties`:

```properties
centralPortalUsername=...
centralPortalPassword=...
signing.keyId=...
signing.password=...
signing.secretKeyRingFile=...
```

The public key must be on a key server: `gpg --keyserver keyserver.ubuntu.com --send-keys YOUR_KEY_ID`.

## Central's limits

Central [limits](https://central.sonatype.com/publishing/usage) how many files an organization publishes each month. It needs only `.md5` and `.sha1` checksums, so `gradle.properties` turns off the `.sha256` and `.sha512` files. After a Gradle upgrade, check that `aggregation.zip` still has none.
