# Google Cloud Storage connector

This provider lists live objects and pins their individual generations. Stage reads use the exact generation and metageneration, check the bucket's owning project and creation time, and verify the stored length and CRC32C before completing the partition. GCS listing is paginated, so the plan reports versioned membership. [Cloud Storage request preconditions](https://docs.cloud.google.com/storage/docs/request-preconditions)

## Installation

Install the `GCSConnection` CRD once through the matching `prokrust-crds` chart. Install the controller chart in the Prokrust installation namespace with immutable image and descriptor digests. Supply workspace RoleBindings and the runtime ServiceAccount. Set `controllerApiServerEndpoints` for controller Kubernetes API egress if the system namespace denies it by default. Set runtime egress for Google OAuth, GCS and the workspace artifact store. Enable the generated descriptor through installation configuration. Drain connection roots before uninstalling the controller.

```yaml
apiVersion: google.sources.prokrust.ai/v1beta1
kind: GCSConnection
metadata:
  name: sample-source
spec:
  bucket: example-data
  prefix: exports/
  bucketProjectNumber: "123456789012"
  expectedServiceAccountEmail: source-reader@example-project.iam.gserviceaccount.com
  credentialsSecretRef:
    name: sample-source-credentials
```

The namespaced source Secret contains a `service-account.json` key. The provider checks the file's service-account email against the immutable connection and exchanges a signed assertion for a read-only token at the fixed Google OAuth endpoint. It reopens the mounted Secret after rotation. Source credentials stay in the provider workload. Give the service account `storage.buckets.get`, `storage.objects.list` and `storage.objects.get` for the admitted bucket and scope. Enable Object Versioning and retain pinned generations through staging. [Google service account OAuth](https://developers.google.com/identity/protocols/oauth2/service-account) · [Cloud Storage Object Versioning](https://docs.cloud.google.com/storage/docs/object-versioning)

## Source selection

Use `{schemaVersion: v1, config: {kind: prefix, path: exports/}}` or `{schemaVersion: v1, config: {kind: object, path: exports/file.csv}}`. The provider stages CSV, gzip CSV, TSV, gzip TSV and Parquet as original files. Each object occupies one partition. An unsupported format or encoding fails planning. [Cloud Storage gzip transcoding](https://docs.cloud.google.com/storage/docs/transcoding)

Source-byte usage counts delivered object, metadata and successful token response bytes. Request usage includes token exchanges. The runtime disables automatic HTTP retries. A cold stage attempt requires up to three source requests. Staged-byte usage comes from the SDK. Row and provider-billed byte counters are unavailable for original-file scans.

## Workload identity

For GKE workload impersonation, set `authMode: impersonation` and omit `credentialsSecretRef`. The admitted provider workload identity requests a short-lived, read-only token for `expectedServiceAccountEmail` through the fixed IAM Credentials API. Grant the runtime identity impersonation on that source service account only, and grant source storage access to the source service account. The runtime's own artifact identity continues to use workload credentials separately. Permit the GKE metadata route and Google APIs in runtime egress. [GKE workload identity](https://cloud.google.com/kubernetes-engine/docs/how-to/workload-identity)

## Build and check

Use Rustup with the toolchain in `rust-toolchain.toml`, Git, CMake, a C/C++
toolchain, Python 3.12 or later, Go 1.23 or later, and Helm 3.19. The tests use local fixtures.
Cargo fetches the [connector SDK](https://github.com/prokrust-ai/connector-sdk)
and protocol at the exact public revision in `Cargo.lock`.

```sh
sh scripts/check.sh
docker build --target runtime --build-arg PROKRUST_BUILD_VERSION=1.0.0-dev -t connector-gcs:dev .
```

The check runs formatting, Clippy, locked tests and chart renders. The Docker
image runs the connector runtime by default. Pass `controller` for controller
mode. Running either mode requires the corresponding installation resources.

Use `sh scripts/check.sh admission` to exercise the rendered policies against
the Go tests from the locked SDK. Reference checks compare the rendered CRD,
descriptor and committed SDK catalog without recompiling the controller.
CI leaves Dockerfile and binary finalizer validation to the release build.

## Contribute

Edit `descriptor/` and keep the copies in
`charts/connector-gcs/files/registry/` in sync. The chart under
`charts/prokrust-gcs-crds/` contains the provider's CRD source.
Coordinate schema changes with the core CRD release before installation.
For SDK updates, change every SDK revision in `Cargo.toml` and update
`Cargo.lock`. From the matching SDK checkout, run
`python3 scripts/export-status-reference.py --provider /path/to/connector-gcs`.
Review the generated condition catalog and rerun this repository's checks.

## Releases

To cut a release candidate, merge `main` into `pre-release` through a pull
request using a merge commit. For a stable release, merge `main` into
`release` the same way. [Promotion](.github/workflows/promote.yml) tags
the tested `main` commit. [Publication](.github/workflows/publish.yml) uses
one version for the GitHub release, runtime image, descriptor and both signed
Helm charts.

- Install the [controller](charts/connector-gcs/README.md) from `oci://ar.prokrust.io/charts/connector-gcs`.
- The shared `prokrust-crds` chart uses `oci://ar.prokrust.io/charts/prokrust-gcs-crds`
  as an optional dependency. Set `features.connectors.gcs=true` there.
  Keep a single owner for the CRD in each cluster.

Use a verified release for installation. Local builds are for development.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
