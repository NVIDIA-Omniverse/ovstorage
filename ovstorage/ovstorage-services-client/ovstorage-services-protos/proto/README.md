# Vendored Storage Service contracts

`build.rs` compiles the `.proto` files in this directory. They are vendored, unmodified, from the Omniverse Storage Service API release bundles that the usd-content-workspace project publishes on NGC (the [`storage-api`](https://catalog.ngc.nvidia.com/orgs/nvidia/teams/omniverse/resources/storage-api) and [`notifications-consumer-api`](https://catalog.ngc.nvidia.com/orgs/nvidia/teams/omniverse/resources/notifications-consumer-api) resources) and documents in the [Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html). That guide is the reference for the full API contracts, their generated docs, conformance material and service deployment.

| Directory | Upstream bundle | Version | Files |
|---|---|---|---|
| `storage-api/` | Storage API | `1.0.0-beta.4` | the `v1alpha` capabilities, fileobject, filefolder, metadata and versioning protos |
| `notifications-consumer/` | Notifications API, consumer | `1.5.3` (API `v1beta`) | `event_consumer.proto` |

Only the files `build.rs` compiles are vendored. To compile another contract, such as the Storage API `v1beta` services, copy it from the upstream bundle at the version recorded here, or refresh every file in a directory to a newer upstream release and update this table in the same change.

Do not edit these files in place: a change to a contract goes to the upstream API first and arrives here as a refresh.

## License

These contracts are NVIDIA proprietary material (`SPDX-License-Identifier: LicenseRef-NvidiaProprietary` in each file) and are not covered by the repository's Apache-2.0 grant. Each directory keeps the license files its upstream bundle ships, byte-identical:

- `storage-api/`: [`LICENSE.txt`](storage-api/LICENSE.txt) (a reference copy of the NVIDIA Software License Agreement), [`LICENSE_HEADER.txt`](storage-api/LICENSE_HEADER.txt) (the `LicenseRef-NvidiaProprietary` notice its files carry), and [`PRODUCT_TERMS_OMNIVERSE.txt`](storage-api/PRODUCT_TERMS_OMNIVERSE.txt) (the Product-Specific Terms for NVIDIA Omniverse).
- `notifications-consumer/`: [`LICENSE.txt`](notifications-consumer/LICENSE.txt) (the `LicenseRef-NvidiaProprietary` notice), [`OSS_LICENSE.txt`](notifications-consumer/OSS_LICENSE.txt) (a reference copy of the NVIDIA Software License Agreement), and [`PRODUCT_TERMS_OMNIVERSE.txt`](notifications-consumer/PRODUCT_TERMS_OMNIVERSE.txt) (the Product-Specific Terms for NVIDIA Omniverse).
