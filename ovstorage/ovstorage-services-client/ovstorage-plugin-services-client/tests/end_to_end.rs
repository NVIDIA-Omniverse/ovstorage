// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end test: stand up an in-memory tonic FileObjectService, point
//! `OmniverseStorageBackend` at it via a duplex transport, exercise stat +
//! write_redirect (single + multipart) + continue_write.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;

use bytes::Bytes;
use futures::Stream;
use futures::StreamExt;
use ovstorage_plugin::{
    AccessDecision, AccessOps, BackendId, ByteRange, CancellationToken, Capabilities, ChecksumSet,
    CopyOptions, DeleteOptions, EtagStrength, IfDestExists, InfoFields, ListOptions,
    ListVersionsOptions, ObjectInfo, ObjectKind, ReadOptions, ReadResult, RedirectResult,
    RedirectResultBatch, RenameOptions, ResolvedTarget, StatOptions, UpdateMetadataOptions, Url,
    WriteOptions, WriteStep,
};
use ovstorage_plugin_services_client::auth::DiscoveryState;
use ovstorage_plugin_services_client::backend::OmniverseStorageBackend;
use ovstorage_plugin_services_client::factory::build_auth_state;
use ovstorage_plugin_services_client::transport::OmniverseStorageTransport;
use ovstorage_services_protos::google::protobuf::{ListValue, Timestamp, Value, value::Kind};
use ovstorage_services_protos::nvidia::omniverse::storage::filefolder::v1alpha as ff;
use ovstorage_services_protos::nvidia::omniverse::storage::fileobject::v1alpha as fo;
use ovstorage_services_protos::nvidia::omniverse::storage::metadata::v1alpha as md;
use ovstorage_services_protos::nvidia::omniverse::storage::versioning::v1alpha as ver;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

type ListStatReceiver = mpsc::Receiver<std::result::Result<ff::ListStatResponse, Status>>;
type ListStatSender = mpsc::Sender<std::result::Result<ff::ListStatResponse, Status>>;

#[derive(Default, Clone)]
struct Recorded {
    completed_redirects: Vec<fo::CompleteRedirectUploadRequest>,
    completed_multiparts: Vec<fo::CompleteMultipartUploadRequest>,
    aborted_multiparts: Vec<fo::AbortMultipartUploadRequest>,
    stat_calls: u32,
    list_stat_requests: Vec<ff::ListStatRequest>,
    copy_requests: Vec<fo::CopyRequest>,
    move_requests: Vec<fo::MoveRequest>,
    read_calls: Vec<fo::ReadRequest>,
    read_from_address_calls: Vec<fo::ReadFromAddressRequest>,
    enumerate_versions_calls: Vec<ver::EnumerateVersionsRequest>,
    get_metadata_requests: Vec<md::GetMetadataRequest>,
    update_metadata_requests: Vec<md::UpdateMetadataRequest>,
    delete_metadata_requests: Vec<md::DeleteMetadataRequest>,
    /// How the fake metadata service answers `UpdateMetadata`. Lives here
    /// rather than in a constructor argument so a test can flip it without
    /// threading a parameter through six `spawn_fake_server_*` wrappers.
    update_metadata_behavior: UpdateMetadataBehavior,
    /// How `Stat` populates `ResourceInfo.resource_identity`.
    stat_identity_behavior: IdentityBehavior,
    /// How commit RPCs (`Write`, `CompleteRedirectUpload`,
    /// `CompleteMultipartUpload`, `Copy`, `Move`) populate `resource_identity`.
    commit_identity_behavior: IdentityBehavior,
    /// String keys the fake metadata service returns only for one URI, layered
    /// over its shared entries, so a test can tell an address read from an
    /// identity read.
    metadata_by_uri: Vec<(String, Vec<(String, String)>)>,
}

/// How a fake RPC populates `ResourceIdentity` on its response.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
enum IdentityBehavior {
    #[default]
    Populated,
    Missing,
    Empty,
}

impl IdentityBehavior {
    fn into_resource_identity(
        self,
        default_encoded: impl Into<String>,
    ) -> Option<fo::ResourceIdentity> {
        match self {
            IdentityBehavior::Populated => Some(fo::ResourceIdentity {
                encoded_identity: default_encoded.into(),
            }),
            IdentityBehavior::Missing => None,
            IdentityBehavior::Empty => Some(fo::ResourceIdentity {
                encoded_identity: String::new(),
            }),
        }
    }
}

/// How `FakeMetadataService::update_metadata` answers. `AlwaysFail` is the
/// post-commit failure the `PartialCompletion` propagation exists to report;
/// `FailKeys` covers a partially-applied map, which is the case the payload
/// deliberately reports per stash rather than per key.
#[derive(Default, Clone, PartialEq, Eq)]
enum UpdateMetadataBehavior {
    #[default]
    Ok,
    /// Fail every key with this gRPC code.
    AlwaysFail(tonic::Code),
    /// Fail only the named keys; the rest are stored.
    FailKeys(Vec<String>, tonic::Code),
}

#[derive(Default, Clone)]
enum WriteServerBehavior {
    /// First Write response is `WriteRedirect`.
    SingleRedirect,
    /// First Write response is `MultipartUpload` with N parts.
    Multipart { parts: u32 },
    #[default]
    Inline,
}

#[derive(Clone, Default)]
enum ReadServerBehavior {
    /// ResourceInfo, then chunks containing the supplied payload.
    Chunks { payload: Vec<u8> },
    /// ResourceInfo, then a Redirect to a presigned URL.
    Redirect {
        url: String,
        headers: Vec<(String, String)>,
    },
    /// ResourceInfo only (zero-byte body).
    #[default]
    Empty,
    /// Server rejects with NOT_FOUND — simulates an identity supplied
    /// via if_match that the service cannot honor.
    RejectNotFound,
    /// Server explicitly refuses the supplied identity precondition.
    RejectFailedPrecondition,
}

#[derive(Clone)]
struct VersionServerBehavior {
    /// The frames every `EnumerateVersions` call answers with, unless the
    /// requested address has its own row in `responses_by_address`.
    responses: Vec<ver::EnumerateVersionsResponse>,
    /// Per-address frames, so a listing with several file entries can prove
    /// each entry received its own lookup's answer rather than a neighbour's.
    responses_by_address: Vec<(String, Vec<ver::EnumerateVersionsResponse>)>,
    reject_invalid_argument: bool,
}

impl Default for VersionServerBehavior {
    fn default() -> Self {
        Self {
            responses: vec![ver::EnumerateVersionsResponse {
                versions_order: ver::VersionsOrder::NewestFirst as i32,
                items: vec![version_info(
                    "omni://server/path?version=v1",
                    "v1",
                    "2026-01",
                )],
            }],
            responses_by_address: Vec::new(),
            reject_invalid_argument: false,
        }
    }
}

#[derive(Clone, Default)]
struct CapabilityServerBehavior {
    folder_mode: Option<ff::FolderMode>,
    optimistic_supports_write: Option<bool>,
    optimistic_supports_delete: Option<bool>,
}

#[derive(Clone)]
struct FakeFileObjectService {
    behavior: Arc<Mutex<WriteServerBehavior>>,
    read_behavior: Arc<Mutex<ReadServerBehavior>>,
    capability_behavior: Arc<Mutex<CapabilityServerBehavior>>,
    recorded: Arc<Mutex<Recorded>>,
}

#[tonic::async_trait]
impl fo::file_object_service_server::FileObjectService for FakeFileObjectService {
    type EnumerateStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::EnumerateResponse, Status>> + Send>>;
    type ReadStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::ReadResponse, Status>> + Send>>;
    type ReadFromAddressStream = Pin<
        Box<dyn Stream<Item = std::result::Result<fo::ReadFromAddressResponse, Status>> + Send>,
    >;
    type WriteStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::WriteResponse, Status>> + Send>>;

    async fn enumerate(
        &self,
        _req: Request<fo::EnumerateRequest>,
    ) -> std::result::Result<Response<Self::EnumerateStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn stat(
        &self,
        req: Request<fo::StatRequest>,
    ) -> std::result::Result<Response<fo::StatResponse>, Status> {
        let stat_identity_behavior = {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.stat_calls += 1;
            recorded.stat_identity_behavior
        };
        let address = req.into_inner().resource_address;
        if address.ends_with('/') {
            return Err(Status::invalid_argument("Cannot stat a folder"));
        }
        if address.contains("missing") || address.contains("folder") {
            return Err(Status::not_found("simulated missing object"));
        }
        Ok(Response::new(fo::StatResponse {
            resource_info: Some(fo::ResourceInfo {
                resource_identity: stat_identity_behavior
                    .into_resource_identity(format!("identity:{address}")),
                metadata: Some(fo::Metadata {
                    data_object_size: Some(42),
                    last_modified_timestamp: None,
                }),
            }),
        }))
    }

    async fn read(
        &self,
        req: Request<fo::ReadRequest>,
    ) -> std::result::Result<Response<Self::ReadStream>, Status> {
        let inner = req.into_inner();
        self.recorded.lock().unwrap().read_calls.push(inner.clone());
        let behavior = self.read_behavior.lock().unwrap().clone();
        if matches!(behavior, ReadServerBehavior::RejectNotFound) {
            return Err(Status::not_found("simulated rejected identity"));
        }
        if matches!(behavior, ReadServerBehavior::RejectFailedPrecondition) {
            return Err(Status::failed_precondition("simulated rejected identity"));
        }
        let (tx, rx) = mpsc::channel(8);
        let total_size: u64 = match &behavior {
            ReadServerBehavior::Chunks { payload } => payload.len() as u64,
            _ => 0,
        };
        // First frame: Metadata (note: Read RPC's reply omits ResourceInfo;
        // the identity is implicit from the request).
        tx.send(Ok(fo::ReadResponse {
            reply_type: Some(fo::read_response::ReplyType::Metadata(fo::Metadata {
                data_object_size: Some(total_size),
                last_modified_timestamp: None,
            })),
        }))
        .await
        .ok();
        match behavior {
            ReadServerBehavior::Chunks { payload } => {
                let mid = payload.len() / 2;
                let (lo, hi) = payload.split_at(mid);
                tx.send(Ok(fo::ReadResponse {
                    reply_type: Some(fo::read_response::ReplyType::Chunk(fo::Chunk {
                        chunk: Bytes::copy_from_slice(lo),
                    })),
                }))
                .await
                .ok();
                tx.send(Ok(fo::ReadResponse {
                    reply_type: Some(fo::read_response::ReplyType::Chunk(fo::Chunk {
                        chunk: Bytes::copy_from_slice(hi),
                    })),
                }))
                .await
                .ok();
            }
            ReadServerBehavior::Redirect { url, headers } => {
                #[allow(deprecated)]
                let redirect = fo::Redirect {
                    redirect_target_url: url,
                    method: String::new(),
                    additional_headers: headers
                        .into_iter()
                        .map(|(name, value)| fo::Header { name, value })
                        .collect(),
                };
                tx.send(Ok(fo::ReadResponse {
                    reply_type: Some(fo::read_response::ReplyType::Redirect(redirect)),
                }))
                .await
                .ok();
            }
            ReadServerBehavior::Empty
            | ReadServerBehavior::RejectNotFound
            | ReadServerBehavior::RejectFailedPrecondition => {}
        }
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn read_from_address(
        &self,
        req: Request<fo::ReadFromAddressRequest>,
    ) -> std::result::Result<Response<Self::ReadFromAddressStream>, Status> {
        let inner = req.into_inner();
        self.recorded
            .lock()
            .unwrap()
            .read_from_address_calls
            .push(inner.clone());
        let address = inner.resource_address;
        let behavior = self.read_behavior.lock().unwrap().clone();
        if matches!(behavior, ReadServerBehavior::RejectNotFound) {
            return Err(Status::not_found("simulated missing object"));
        }
        if matches!(behavior, ReadServerBehavior::RejectFailedPrecondition) {
            return Err(Status::failed_precondition("simulated rejected identity"));
        }
        let (tx, rx) = mpsc::channel(8);
        // First: ResourceInfo.
        let total_size: u64 = match &behavior {
            ReadServerBehavior::Chunks { payload } => payload.len() as u64,
            _ => 0,
        };
        tx.send(Ok(fo::ReadFromAddressResponse {
            reply_type: Some(fo::read_from_address_response::ReplyType::ResourceInfo(
                fo::ResourceInfo {
                    resource_identity: Some(fo::ResourceIdentity {
                        encoded_identity: format!("identity:{address}"),
                    }),
                    metadata: Some(fo::Metadata {
                        data_object_size: Some(total_size),
                        last_modified_timestamp: None,
                    }),
                },
            )),
        }))
        .await
        .ok();
        match behavior {
            ReadServerBehavior::Chunks { payload } => {
                // Send the body as two chunks to exercise the prepend-and-chain path.
                let mid = payload.len() / 2;
                let (lo, hi) = payload.split_at(mid);
                tx.send(Ok(fo::ReadFromAddressResponse {
                    reply_type: Some(fo::read_from_address_response::ReplyType::Chunk(
                        fo::Chunk {
                            chunk: Bytes::copy_from_slice(lo),
                        },
                    )),
                }))
                .await
                .ok();
                tx.send(Ok(fo::ReadFromAddressResponse {
                    reply_type: Some(fo::read_from_address_response::ReplyType::Chunk(
                        fo::Chunk {
                            chunk: Bytes::copy_from_slice(hi),
                        },
                    )),
                }))
                .await
                .ok();
            }
            ReadServerBehavior::Redirect { url, headers } => {
                #[allow(deprecated)]
                let redirect = fo::Redirect {
                    redirect_target_url: url,
                    method: String::new(),
                    additional_headers: headers
                        .into_iter()
                        .map(|(name, value)| fo::Header { name, value })
                        .collect(),
                };
                tx.send(Ok(fo::ReadFromAddressResponse {
                    reply_type: Some(fo::read_from_address_response::ReplyType::Redirect(
                        redirect,
                    )),
                }))
                .await
                .ok();
            }
            ReadServerBehavior::Empty
            | ReadServerBehavior::RejectNotFound
            | ReadServerBehavior::RejectFailedPrecondition => {}
        }
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn fetch_write_type_info(
        &self,
        _req: Request<fo::FetchWriteTypeInfoRequest>,
    ) -> std::result::Result<Response<fo::FetchWriteTypeInfoResponse>, Status> {
        Ok(Response::new(fo::FetchWriteTypeInfoResponse {
            write_type_intervals: vec![fo::WriteTypeForSizeInterval {
                minimum_data_object_size: 0,
                maximum_data_object_size: u64::MAX,
                preferred_upload_method: fo::UploadPreference::Redirect as i32,
            }],
        }))
    }

    async fn write(
        &self,
        req: Request<Streaming<fo::WriteRequest>>,
    ) -> std::result::Result<Response<Self::WriteStream>, Status> {
        let mut inbound = req.into_inner();
        // Drain the params message; chunks (if any) follow but we don't read
        // them since we're testing the redirect path.
        let _params = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("missing params"))?;
        let behavior = self.behavior.lock().unwrap().clone();
        let (tx, rx) = mpsc::channel(4);
        match behavior {
            WriteServerBehavior::SingleRedirect => {
                let redirect = fo::WriteRedirectProperties {
                    redirect_target_url: "https://upload.example/put".into(),
                    method: fo::UploadMethod::Put as i32,
                    additional_headers: Vec::new(),
                    completion_header_names: vec!["etag".into()],
                };
                tx.send(Ok(fo::WriteResponse {
                    write_response_type: Some(
                        fo::write_response::WriteResponseType::WriteRedirect(redirect),
                    ),
                }))
                .await
                .ok();
            }
            WriteServerBehavior::Multipart { parts } => {
                let first_part = fo::WriteRedirectProperties {
                    redirect_target_url: "https://upload.example/part0".into(),
                    method: fo::UploadMethod::Put as i32,
                    additional_headers: Vec::new(),
                    completion_header_names: vec!["etag".into()],
                };
                tx.send(Ok(fo::WriteResponse {
                    write_response_type: Some(
                        fo::write_response::WriteResponseType::MultipartUpload(
                            fo::CreateMultipartUploadResponse {
                                upload_id: "test-upload-id".into(),
                                first_part_write_redirect: Some(first_part),
                                maximum_parts_number: Some(parts),
                                minimum_size_per_part: Some(1),
                                maximum_size_per_part: Some(1024 * 1024),
                            },
                        ),
                    ),
                }))
                .await
                .ok();
            }
            WriteServerBehavior::Inline => {
                let commit_identity_behavior =
                    self.recorded.lock().unwrap().commit_identity_behavior;
                tx.send(Ok(fo::WriteResponse {
                    write_response_type: Some(fo::write_response::WriteResponseType::ResourceInfo(
                        fo::ResourceInfo {
                            resource_identity: commit_identity_behavior
                                .into_resource_identity("etag-inline"),
                            metadata: Some(fo::Metadata {
                                data_object_size: Some(0),
                                last_modified_timestamp: None,
                            }),
                        },
                    )),
                }))
                .await
                .ok();
            }
        }
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn complete_redirect_upload(
        &self,
        req: Request<fo::CompleteRedirectUploadRequest>,
    ) -> std::result::Result<Response<fo::CompleteRedirectUploadResponse>, Status> {
        let commit_identity_behavior = {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.completed_redirects.push(req.get_ref().clone());
            recorded.commit_identity_behavior
        };
        Ok(Response::new(fo::CompleteRedirectUploadResponse {
            resource_info: Some(fo::ResourceInfo {
                resource_identity: commit_identity_behavior
                    .into_resource_identity("etag-after-redirect"),
                metadata: Some(fo::Metadata {
                    data_object_size: Some(100),
                    last_modified_timestamp: None,
                }),
            }),
        }))
    }

    async fn upload_part(
        &self,
        _req: Request<fo::UploadPartRequest>,
    ) -> std::result::Result<Response<fo::UploadPartResponse>, Status> {
        Ok(Response::new(fo::UploadPartResponse {
            part_write_redirects: vec![fo::WriteRedirectProperties {
                redirect_target_url: "https://upload.example/part1".into(),
                method: fo::UploadMethod::Put as i32,
                additional_headers: Vec::new(),
                completion_header_names: vec!["etag".into()],
            }],
        }))
    }

    async fn complete_multipart_upload(
        &self,
        req: Request<fo::CompleteMultipartUploadRequest>,
    ) -> std::result::Result<Response<fo::CompleteMultipartUploadResponse>, Status> {
        let commit_identity_behavior = {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.completed_multiparts.push(req.get_ref().clone());
            recorded.commit_identity_behavior
        };
        Ok(Response::new(fo::CompleteMultipartUploadResponse {
            resource_info: Some(fo::ResourceInfo {
                resource_identity: commit_identity_behavior
                    .into_resource_identity("etag-after-multipart"),
                metadata: Some(fo::Metadata {
                    data_object_size: Some(2048),
                    last_modified_timestamp: None,
                }),
            }),
        }))
    }

    async fn abort_multipart_upload(
        &self,
        req: Request<fo::AbortMultipartUploadRequest>,
    ) -> std::result::Result<Response<fo::AbortMultipartUploadResponse>, Status> {
        self.recorded
            .lock()
            .unwrap()
            .aborted_multiparts
            .push(req.into_inner());
        Ok(Response::new(fo::AbortMultipartUploadResponse {}))
    }

    async fn delete(
        &self,
        _req: Request<fo::DeleteRequest>,
    ) -> std::result::Result<Response<fo::DeleteResponse>, Status> {
        Ok(Response::new(fo::DeleteResponse {}))
    }

    async fn copy(
        &self,
        req: Request<fo::CopyRequest>,
    ) -> std::result::Result<Response<fo::CopyResponse>, Status> {
        let inner = req.into_inner();
        let rejected_source = inner
            .source_resource_identity
            .as_ref()
            .map(|identity| identity.encoded_identity.as_str() == "rejected-v1")
            .unwrap_or(false);
        let commit_identity_behavior = {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.copy_requests.push(inner);
            recorded.commit_identity_behavior
        };
        if rejected_source {
            return Err(Status::not_found("simulated rejected source identity"));
        }
        Ok(Response::new(fo::CopyResponse {
            resource_identity: commit_identity_behavior.into_resource_identity("copy-result-etag"),
        }))
    }

    async fn r#move(
        &self,
        req: Request<fo::MoveRequest>,
    ) -> std::result::Result<Response<fo::MoveResponse>, Status> {
        let inner = req.into_inner();
        let commit_identity_behavior = {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.move_requests.push(inner);
            recorded.commit_identity_behavior
        };
        Ok(Response::new(fo::MoveResponse {
            resource_identity: commit_identity_behavior.into_resource_identity("move-result-etag"),
        }))
    }

    async fn get_optimistic_locking_support(
        &self,
        _req: Request<fo::GetOptimisticLockingSupportRequest>,
    ) -> std::result::Result<Response<fo::GetOptimisticLockingSupportResponse>, Status> {
        let behavior = self.capability_behavior.lock().unwrap().clone();
        let Some(supports_write) = behavior.optimistic_supports_write else {
            return Err(Status::unimplemented("unused"));
        };
        let supports_delete = behavior
            .optimistic_supports_delete
            .unwrap_or(supports_write);
        Ok(Response::new(fo::GetOptimisticLockingSupportResponse {
            supports_write,
            supports_delete,
            supports_copy: false,
            supports_move: false,
        }))
    }
}

#[derive(Clone)]
struct FakeFileFolderService {
    recorded: Arc<Mutex<Recorded>>,
    capability_behavior: Arc<Mutex<CapabilityServerBehavior>>,
    list_stat_stream: Arc<Mutex<Option<ListStatReceiver>>>,
}

#[tonic::async_trait]
impl ff::file_folder_service_server::FileFolderService for FakeFileFolderService {
    type ListStream =
        Pin<Box<dyn Stream<Item = std::result::Result<ff::ListResponse, Status>> + Send>>;
    type ListStatStream =
        Pin<Box<dyn Stream<Item = std::result::Result<ff::ListStatResponse, Status>> + Send>>;

    async fn list(
        &self,
        _req: Request<ff::ListRequest>,
    ) -> std::result::Result<Response<Self::ListStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_stat(
        &self,
        req: Request<ff::ListStatRequest>,
    ) -> std::result::Result<Response<Self::ListStatStream>, Status> {
        let req = req.into_inner();
        self.recorded
            .lock()
            .unwrap()
            .list_stat_requests
            .push(req.clone());
        if let Some(receiver) = self.list_stat_stream.lock().unwrap().take() {
            return Ok(Response::new(Box::pin(ReceiverStream::new(receiver))));
        }
        let uri = req.folder.map(|folder| folder.uri).unwrap_or_default();
        if uri.contains("missing") {
            Err(Status::not_found("simulated missing folder"))
        } else if uri.contains("forbidden") {
            Err(Status::permission_denied("simulated denied listing"))
        } else if uri.ends_with('/') {
            Ok(Response::new(Box::pin(tokio_stream::once(Ok(
                ff::ListStatResponse::default(),
            )))))
        } else {
            Err(Status::unimplemented("unused"))
        }
    }

    async fn create_folder(
        &self,
        _req: Request<ff::CreateFolderRequest>,
    ) -> std::result::Result<Response<ff::CreateFolderResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn delete_folder(
        &self,
        _req: Request<ff::DeleteFolderRequest>,
    ) -> std::result::Result<Response<ff::DeleteFolderResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_folder_mode(
        &self,
        _req: Request<ff::GetFolderModeRequest>,
    ) -> std::result::Result<Response<ff::GetFolderModeResponse>, Status> {
        let behavior = self.capability_behavior.lock().unwrap().clone();
        let Some(folder_mode) = behavior.folder_mode else {
            return Err(Status::unimplemented("unused"));
        };
        Ok(Response::new(ff::GetFolderModeResponse {
            folder_mode: folder_mode as i32,
        }))
    }
}

#[derive(Clone)]
struct FakeVersioningService {
    behavior: Arc<Mutex<VersionServerBehavior>>,
    recorded: Arc<Mutex<Recorded>>,
}

#[tonic::async_trait]
impl ver::versioning_service_server::VersioningService for FakeVersioningService {
    type EnumerateVersionsStream = Pin<
        Box<dyn Stream<Item = std::result::Result<ver::EnumerateVersionsResponse, Status>> + Send>,
    >;

    async fn enumerate_versions(
        &self,
        req: Request<ver::EnumerateVersionsRequest>,
    ) -> std::result::Result<Response<Self::EnumerateVersionsStream>, Status> {
        let request = req.into_inner();
        let requested = request.resource_address.clone();
        self.recorded
            .lock()
            .unwrap()
            .enumerate_versions_calls
            .push(request);
        let behavior = self.behavior.lock().unwrap().clone();
        if behavior.reject_invalid_argument {
            return Err(Status::invalid_argument(
                "version resource addresses cannot be enumerated",
            ));
        }
        let responses = behavior
            .responses_by_address
            .into_iter()
            .find(|(address, _)| *address == requested)
            .map(|(_, responses)| responses)
            .unwrap_or(behavior.responses);
        let stream = tokio_stream::iter(responses.into_iter().map(Ok));
        Ok(Response::new(Box::pin(stream)))
    }
}

async fn spawn_fake_server(
    behavior: WriteServerBehavior,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full(behavior, ReadServerBehavior::default(), AclResponse::None).await
}

async fn spawn_fake_server_with_read(
    behavior: WriteServerBehavior,
    read_behavior: ReadServerBehavior,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full(behavior, read_behavior, AclResponse::None).await
}

async fn spawn_fake_server_with_versions(
    version_behavior: VersionServerBehavior,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full_with_versions(
        WriteServerBehavior::Inline,
        ReadServerBehavior::default(),
        AclResponse::None,
        version_behavior,
    )
    .await
}

#[derive(Clone)]
enum AclResponse {
    /// Server has no record of this object's metadata at all.
    None,
    /// Reject the all-metadata query with the supplied gRPC status.
    RejectAll(tonic::Code),
    /// Server returns an `acl` user-metadata key with the supplied list of
    /// permission tokens.
    Acl(Vec<&'static str>),
    /// Server returns metadata but no `acl` key.
    OtherKey,
}

#[derive(Clone)]
struct FakeMetadataService {
    response: Arc<Mutex<AclResponse>>,
    entries: Arc<Mutex<std::collections::HashMap<String, md::UserMetadataValue>>>,
    recorded: Arc<Mutex<Recorded>>,
}

#[tonic::async_trait]
impl md::metadata_service_server::MetadataService for FakeMetadataService {
    async fn get_metadata(
        &self,
        req: Request<md::GetMetadataRequest>,
    ) -> std::result::Result<Response<md::GetMetadataResponse>, Status> {
        let request = req.into_inner();
        self.recorded
            .lock()
            .unwrap()
            .get_metadata_requests
            .push(request.clone());
        let response = self.response.lock().unwrap().clone();
        let per_uri: Vec<(String, String)> = self
            .recorded
            .lock()
            .unwrap()
            .metadata_by_uri
            .iter()
            .filter(|(uri, _)| *uri == request.uri)
            .flat_map(|(_, keys)| keys.clone())
            .collect();
        if request.user_metadata_keys.is_empty()
            && let AclResponse::RejectAll(code) = &response
        {
            return Err(Status::new(
                *code,
                "empty user_metadata_keys is not supported",
            ));
        }
        let mut user_metadata = self.entries.lock().unwrap().clone();
        user_metadata
            .entry("modified_by".to_string())
            .or_insert_with(|| md::UserMetadataValue {
                value: Some(Value {
                    kind: Some(Kind::StringValue("alice@example".into())),
                }),
                etag: String::new(),
            });
        user_metadata
            .entry("created_by".to_string())
            .or_insert_with(|| md::UserMetadataValue {
                value: Some(Value {
                    kind: Some(Kind::StringValue("bob@example".into())),
                }),
                etag: String::new(),
            });
        match response {
            AclResponse::None => {}
            AclResponse::Acl(tokens) => {
                let values: Vec<Value> = tokens
                    .into_iter()
                    .map(|t| Value {
                        kind: Some(Kind::StringValue(t.into())),
                    })
                    .collect();
                user_metadata.insert(
                    "acl".to_string(),
                    md::UserMetadataValue {
                        value: Some(Value {
                            kind: Some(Kind::ListValue(ListValue { values })),
                        }),
                        etag: String::new(),
                    },
                );
            }
            AclResponse::RejectAll(_) => {}
            AclResponse::OtherKey => {
                user_metadata.insert(
                    "label".to_string(),
                    md::UserMetadataValue {
                        value: Some(Value {
                            kind: Some(Kind::StringValue("widget".into())),
                        }),
                        etag: String::new(),
                    },
                );
            }
        }
        for (key, value) in per_uri {
            user_metadata.insert(
                key,
                md::UserMetadataValue {
                    value: Some(Value {
                        kind: Some(Kind::StringValue(value)),
                    }),
                    etag: String::new(),
                },
            );
        }
        if !request.user_metadata_keys.is_empty() {
            user_metadata.retain(|key, _| {
                request
                    .user_metadata_keys
                    .iter()
                    .any(|wanted| wanted == key)
            });
        }
        Ok(Response::new(md::GetMetadataResponse { user_metadata }))
    }

    async fn update_metadata(
        &self,
        req: Request<md::UpdateMetadataRequest>,
    ) -> std::result::Result<Response<md::UpdateMetadataResponse>, Status> {
        let request = req.into_inner();
        let behavior = {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.update_metadata_requests.push(request.clone());
            recorded.update_metadata_behavior.clone()
        };
        match &behavior {
            UpdateMetadataBehavior::Ok => {}
            UpdateMetadataBehavior::AlwaysFail(code) => {
                return Err(Status::new(*code, "fake metadata service refused"));
            }
            UpdateMetadataBehavior::FailKeys(keys, code) => {
                if keys.contains(&request.user_metadata_key) {
                    // Name the key: a test asserting WHICH failure reached the
                    // caller cannot do it if every refusal reads the same.
                    return Err(Status::new(
                        *code,
                        format!("fake refused key {}", request.user_metadata_key),
                    ));
                }
            }
        }
        self.entries.lock().unwrap().insert(
            request.user_metadata_key,
            md::UserMetadataValue {
                value: request.user_metadata,
                etag: "metadata-etag".into(),
            },
        );
        Ok(Response::new(md::UpdateMetadataResponse {
            etag: "metadata-etag".into(),
        }))
    }

    async fn delete_metadata(
        &self,
        req: Request<md::DeleteMetadataRequest>,
    ) -> std::result::Result<Response<md::DeleteMetadataResponse>, Status> {
        let request = req.into_inner();
        self.recorded
            .lock()
            .unwrap()
            .delete_metadata_requests
            .push(request.clone());
        self.entries
            .lock()
            .unwrap()
            .remove(&request.user_metadata_key);
        Ok(Response::new(md::DeleteMetadataResponse {}))
    }
}

async fn spawn_fake_server_full(
    behavior: WriteServerBehavior,
    read_behavior: ReadServerBehavior,
    acl_response: AclResponse,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full_with_versions(
        behavior,
        read_behavior,
        acl_response,
        VersionServerBehavior::default(),
    )
    .await
}

async fn spawn_fake_server_full_with_versions(
    behavior: WriteServerBehavior,
    read_behavior: ReadServerBehavior,
    acl_response: AclResponse,
    version_behavior: VersionServerBehavior,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full_with_versions_and_capabilities(
        behavior,
        read_behavior,
        acl_response,
        version_behavior,
        CapabilityServerBehavior::default(),
        capabilities(),
    )
    .await
}

async fn spawn_fake_server_full_with_versions_and_capabilities(
    behavior: WriteServerBehavior,
    read_behavior: ReadServerBehavior,
    acl_response: AclResponse,
    version_behavior: VersionServerBehavior,
    capability_behavior: CapabilityServerBehavior,
    base_capabilities: Capabilities,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full_with_versions_capabilities_and_list(
        behavior,
        read_behavior,
        acl_response,
        version_behavior,
        capability_behavior,
        base_capabilities,
        None,
    )
    .await
}

async fn spawn_fake_server_with_list(
    list_stat_stream: mpsc::Receiver<std::result::Result<ff::ListStatResponse, Status>>,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full_with_versions_capabilities_and_list(
        WriteServerBehavior::Inline,
        ReadServerBehavior::default(),
        AclResponse::None,
        VersionServerBehavior::default(),
        CapabilityServerBehavior::default(),
        capabilities(),
        Some(list_stat_stream),
    )
    .await
}

async fn spawn_fake_server_with_list_and_versions(
    list_stat_stream: ListStatReceiver,
    version_behavior: VersionServerBehavior,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    spawn_fake_server_full_with_versions_capabilities_and_list(
        WriteServerBehavior::Inline,
        ReadServerBehavior::default(),
        AclResponse::None,
        version_behavior,
        CapabilityServerBehavior::default(),
        capabilities(),
        Some(list_stat_stream),
    )
    .await
}

async fn spawn_fake_server_full_with_versions_capabilities_and_list(
    behavior: WriteServerBehavior,
    read_behavior: ReadServerBehavior,
    acl_response: AclResponse,
    version_behavior: VersionServerBehavior,
    capability_behavior: CapabilityServerBehavior,
    base_capabilities: Capabilities,
    list_stat_stream: Option<mpsc::Receiver<std::result::Result<ff::ListStatResponse, Status>>>,
) -> (OmniverseStorageBackend, Arc<Mutex<Recorded>>) {
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let capability_behavior = Arc::new(Mutex::new(capability_behavior));
    let service = FakeFileObjectService {
        behavior: Arc::new(Mutex::new(behavior)),
        read_behavior: Arc::new(Mutex::new(read_behavior)),
        capability_behavior: capability_behavior.clone(),
        recorded: recorded.clone(),
    };
    let filefolder_service = FakeFileFolderService {
        recorded: recorded.clone(),
        capability_behavior: capability_behavior.clone(),
        list_stat_stream: Arc::new(Mutex::new(list_stat_stream)),
    };
    let metadata_service = FakeMetadataService {
        response: Arc::new(Mutex::new(acl_response)),
        entries: Arc::new(Mutex::new(std::collections::HashMap::new())),
        recorded: recorded.clone(),
    };
    let versioning_service = FakeVersioningService {
        behavior: Arc::new(Mutex::new(version_behavior)),
        recorded: recorded.clone(),
    };
    let (client, server) = tokio::io::duplex(64 * 1024);
    let mut server_io = Some(server);
    let server_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(fo::file_object_service_server::FileObjectServiceServer::new(service))
            .add_service(
                ff::file_folder_service_server::FileFolderServiceServer::new(filefolder_service),
            )
            .add_service(md::metadata_service_server::MetadataServiceServer::new(
                metadata_service,
            ))
            .add_service(
                ver::versioning_service_server::VersioningServiceServer::new(versioning_service),
            )
            .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(
                server_io.take().unwrap(),
            )))
            .await
            .ok();
    });
    let mut client_io = Some(client);
    let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_| {
            let io = client_io.take().expect("connector called twice");
            async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(io)) }
        }))
        .await
        .expect("duplex connect");
    let auth = DiscoveryState::new("default");
    let transport = OmniverseStorageTransport::with_channel(channel, auth);
    let backend =
        OmniverseStorageBackend::new("http://duplex".into(), base_capabilities, transport);
    // Detach the server task; it shuts down when its duplex peer closes.
    drop(server_task);
    (backend, recorded)
}

fn capabilities() -> Capabilities {
    Capabilities::empty()
}

fn target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/path").unwrap(),
    }
}

fn missing_target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/missing").unwrap(),
    }
}

fn folder_target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/folder/").unwrap(),
    }
}

fn folder_target_without_slash() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/folder").unwrap(),
    }
}

fn missing_folder_target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/missing/").unwrap(),
    }
}

fn forbidden_folder_target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/forbidden/").unwrap(),
    }
}

fn version_info(resource_address: &str, identity: &str, sorting_key: &str) -> ver::VersionInfo {
    ver::VersionInfo {
        resource_info: Some(fo::ResourceInfo {
            resource_identity: Some(fo::ResourceIdentity {
                encoded_identity: identity.into(),
            }),
            metadata: Some(fo::Metadata {
                data_object_size: Some(42),
                last_modified_timestamp: None,
            }),
        }),
        sorting_key: Some(sorting_key.into()),
        resource_address: Some(resource_address.into()),
    }
}

/// `version_info` with facts unlike the ones the fake `Stat` (size 42, no
/// mtime) and `ListStat` fixtures answer with, so an `ObjectInfo` still
/// describing the head is told apart from one describing the pinned version.
fn version_info_with_facts(
    resource_address: &str,
    identity: &str,
    sorting_key: &str,
    size: u64,
    mtime_seconds: i64,
) -> ver::VersionInfo {
    let mut item = version_info(resource_address, identity, sorting_key);
    let metadata = item
        .resource_info
        .as_mut()
        .and_then(|info| info.metadata.as_mut())
        .expect("version_info carries metadata");
    metadata.data_object_size = Some(size);
    metadata.last_modified_timestamp = Some(Timestamp {
        seconds: mtime_seconds,
        nanos: 0,
    });
    item
}

#[tokio::test]
async fn stat_round_trips_through_duplex_channel() {
    let (backend, _) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let info = backend
        .stat(target(), StatOptions::default(), None)
        .await
        .expect("stat ok");
    assert_eq!(info.size, Some(42));
    assert_eq!(info.etag.as_deref(), Some("identity:omni://server/path"));
}

#[tokio::test]
async fn stat_on_trailing_slash_folder_probes_list_stat_without_stat() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let info = backend
        .stat(folder_target(), StatOptions::default(), None)
        .await
        .expect("folder stat ok");
    assert_eq!(info.kind, ObjectKind::Directory);
    assert_eq!(info.address.as_str(), "omni://server/folder/");
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 0);
    assert_eq!(recorded.list_stat_requests.len(), 1);
    assert_eq!(
        recorded.list_stat_requests[0].folder.as_ref().unwrap().uri,
        "omni://server/folder/"
    );
    assert!(recorded.get_metadata_requests.is_empty());
}

#[tokio::test]
async fn stat_on_folder_without_slash_falls_back_to_probe_after_not_found() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let info = backend
        .stat(folder_target_without_slash(), StatOptions::default(), None)
        .await
        .expect("folder stat ok");
    assert_eq!(info.kind, ObjectKind::Directory);
    assert_eq!(info.address.as_str(), "omni://server/folder");
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 1);
    assert_eq!(recorded.list_stat_requests.len(), 1);
    assert_eq!(
        recorded.list_stat_requests[0].folder.as_ref().unwrap().uri,
        "omni://server/folder/"
    );
}

#[tokio::test]
async fn stat_on_missing_folder_is_not_found_with_and_without_slash() {
    for (target, expected_stat_calls) in [(missing_folder_target(), 0), (missing_target(), 1)] {
        let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
        let err = backend
            .stat(target, StatOptions::default(), None)
            .await
            .expect_err("missing folder must not be found");
        assert_eq!(err.code(), ovstorage_plugin::ErrorCode::NotFound);
        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded.stat_calls, expected_stat_calls);
        assert_eq!(recorded.list_stat_requests.len(), 1);
        assert_eq!(
            recorded.list_stat_requests[0].folder.as_ref().unwrap().uri,
            "omni://server/missing/"
        );
    }
}

#[tokio::test]
async fn stat_preserves_not_found_when_folder_probe_rejects_address() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    frame_tx
        .send(Err(Status::invalid_argument(
            "simulated unsupported address",
        )))
        .await
        .unwrap();
    let (backend, recorded) = spawn_fake_server_with_list(frame_rx).await;
    let err = backend
        .stat(missing_target(), StatOptions::default(), None)
        .await
        .expect_err("rejected folder probe must preserve the missing object error");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::NotFound);
    assert_eq!(
        err.message(),
        "omniverse-storage-service: simulated missing object"
    );
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 1);
    assert_eq!(recorded.list_stat_requests.len(), 1);
    assert_eq!(
        recorded.list_stat_requests[0].folder.as_ref().unwrap().uri,
        "omni://server/missing/"
    );
}

#[tokio::test]
async fn stat_on_trailing_slash_folder_propagates_invalid_argument_from_probe() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    frame_tx
        .send(Err(Status::invalid_argument(
            "simulated unsupported address",
        )))
        .await
        .unwrap();
    let (backend, recorded) = spawn_fake_server_with_list(frame_rx).await;
    let err = backend
        .stat(folder_target(), StatOptions::default(), None)
        .await
        .expect_err("a direct folder probe must propagate invalid argument");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::InvalidArgument);
    assert_eq!(
        err.message(),
        "omniverse-storage-service: simulated unsupported address"
    );
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 0);
    assert_eq!(recorded.list_stat_requests.len(), 1);
}

#[tokio::test]
async fn stat_on_missing_target_propagates_denied_or_unavailable_folder_probe() {
    for (status_code, expected_code) in [
        (
            tonic::Code::PermissionDenied,
            ovstorage_plugin::ErrorCode::PermissionDenied,
        ),
        (
            tonic::Code::Unavailable,
            ovstorage_plugin::ErrorCode::Transient,
        ),
    ] {
        let (frame_tx, frame_rx) = mpsc::channel(1);
        frame_tx
            .send(Err(Status::new(status_code, "simulated probe failure")))
            .await
            .unwrap();
        let (backend, recorded) = spawn_fake_server_with_list(frame_rx).await;
        let err = backend
            .stat(missing_target(), StatOptions::default(), None)
            .await
            .expect_err("denied or unavailable folder probe must propagate");
        assert_eq!(err.code(), expected_code);
        assert_eq!(
            err.message(),
            "omniverse-storage-service: simulated probe failure"
        );
        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded.stat_calls, 1);
        assert_eq!(recorded.list_stat_requests.len(), 1);
    }
}

#[tokio::test]
async fn stat_on_file_makes_one_stat_and_no_probe() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let info = backend
        .stat(target(), StatOptions::default(), None)
        .await
        .expect("file stat ok");
    assert_eq!(info.kind, ObjectKind::File);
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 1);
    assert!(recorded.list_stat_requests.is_empty());
}

#[tokio::test]
async fn stat_propagates_a_denied_folder_probe() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let err = backend
        .stat(forbidden_folder_target(), StatOptions::default(), None)
        .await
        .expect_err("denied folder probe must fail");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::PermissionDenied);
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 0);
    assert_eq!(recorded.list_stat_requests.len(), 1);
    assert_eq!(
        recorded.list_stat_requests[0].folder.as_ref().unwrap().uri,
        "omni://server/forbidden/"
    );
}

#[tokio::test]
async fn capabilities_for_root_applies_native_folder_mode_and_optimistic_locking() {
    let (backend, _) = spawn_fake_server_full_with_versions_and_capabilities(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::None,
        VersionServerBehavior::default(),
        CapabilityServerBehavior {
            folder_mode: Some(ff::FolderMode::Native),
            optimistic_supports_write: Some(true),
            optimistic_supports_delete: Some(true),
        },
        Capabilities::empty(),
    )
    .await;
    let address = target().resolved_address;
    let caps = backend
        .capabilities_for_root(&address, ovstorage_plugin::AddressVisibility::Visible)
        .await;
    assert!(caps.has_real_directories);
    assert!(caps.supports_create_directory);
    assert!(caps.supports_delete_directory);
    assert!(caps.supports_if_match_write);
    assert!(caps.supports_if_match_delete);
}

#[tokio::test]
async fn capabilities_for_root_can_turn_off_directory_and_write_locking_bits() {
    let base_capabilities = Capabilities {
        supports_if_match_write: true,
        supports_if_match_delete: true,
        has_real_directories: true,
        supports_create_directory: true,
        supports_delete_directory: true,
        ..Capabilities::empty()
    };
    let (backend, _) = spawn_fake_server_full_with_versions_and_capabilities(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::None,
        VersionServerBehavior::default(),
        CapabilityServerBehavior {
            folder_mode: Some(ff::FolderMode::NoEmpty),
            optimistic_supports_write: Some(false),
            optimistic_supports_delete: Some(false),
        },
        base_capabilities,
    )
    .await;
    let address = target().resolved_address;
    let caps = backend
        .capabilities_for_root(&address, ovstorage_plugin::AddressVisibility::Visible)
        .await;
    assert!(!caps.has_real_directories);
    assert!(!caps.supports_create_directory);
    assert!(!caps.supports_delete_directory);
    assert!(!caps.supports_if_match_write);
    assert!(!caps.supports_if_match_delete);
}

#[tokio::test]
async fn write_redirect_single_completes_via_complete_redirect_upload() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    assert_eq!(batch.redirects.len(), 1);
    let results = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), "remote-etag".into())],
            captured_body: Vec::new(),
        }],
    };
    let step = backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect("continue_write ok");
    match step {
        WriteStep::Done(result) => {
            assert_eq!(result.info.etag.as_deref(), Some("etag-after-redirect"));
        }
        other => panic!("unexpected step: {other:?}"),
    }
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.completed_redirects.len(), 1);
    let req = &recorded.completed_redirects[0];
    assert_eq!(req.destination_resource_address, "omni://server/path");
    let etag = req
        .additional_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("etag"));
    assert!(etag.is_some(), "completion header `etag` should round-trip");
}

#[tokio::test]
async fn write_redirect_multipart_aborts_on_part_failure() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(2 * 1024 * 1024),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    assert_eq!(batch.redirects.len(), 2);
    // Simulate part 1 failing.
    let results = RedirectResultBatch {
        results: vec![
            RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), "p0".into())],
                captured_body: Vec::new(),
            },
            RedirectResult {
                status_code: 503,
                captured_headers: Vec::new(),
                captured_body: Vec::new(),
            },
        ],
    };
    let err = backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect_err("continue_write should fail");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Transient);
    // Give the abort RPC a moment to flush.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let recorded = recorded.lock().unwrap();
    assert_eq!(
        recorded.aborted_multiparts.len(),
        1,
        "aborter should have fired"
    );
    assert_eq!(recorded.aborted_multiparts[0].upload_id, "test-upload-id");
    assert_eq!(recorded.completed_multiparts.len(), 0);
}

#[tokio::test]
async fn read_streams_chunks_when_server_sends_body() {
    let payload = b"hello-omniverse-storage".to_vec();
    let (backend, _) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Chunks {
            payload: payload.clone(),
        },
    )
    .await;
    let result = backend
        .read(target(), ReadOptions::default(), None)
        .await
        .expect("read ok");
    match result {
        ReadResult::Stream { mut stream, info } => {
            assert_eq!(info.size, Some(payload.len() as u64));
            let mut received = Vec::new();
            while let Some(chunk) = stream.next().await {
                received.extend_from_slice(&chunk.expect("chunk ok"));
            }
            assert_eq!(received, payload);
        }
        other => panic!("expected Stream, got {other:?}"),
    }
}

#[tokio::test]
async fn read_returns_redirect_when_server_emits_one() {
    let url = "https://signed.example/blob?sig=abc".to_string();
    let headers = vec![
        (
            "x-amz-server-side-encryption".to_string(),
            "AES256".to_string(),
        ),
        (
            "Authorization".to_string(),
            "AWS4-HMAC-SHA256 …".to_string(),
        ),
    ];
    let (backend, recorded) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Redirect {
            url: url.clone(),
            headers: headers.clone(),
        },
    )
    .await;
    let result = backend
        .read(target(), ReadOptions::default(), None)
        .await
        .expect("read ok");
    match result {
        ReadResult::Redirect(redirect) => {
            assert_eq!(redirect.request.method, "GET");
            assert_eq!(redirect.request.url, url);
            assert_eq!(redirect.request.headers, headers);
            assert_eq!(
                redirect.response_parsing.declared_etag,
                Some("identity:omni://server/path".into()),
            );
            assert_eq!(
                redirect.response_parsing.etag_strength,
                EtagStrength::Strong
            );
            assert_eq!(redirect.response_parsing.etag_header, None);
            assert_eq!(redirect.scope.physical_url_prefix, url);
            assert!(redirect.scope.operations.read);
            assert!(!redirect.scope.operations.write);
        }
        other => panic!("expected Redirect, got {other:?}"),
    }
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.read_from_address_calls.len(), 1);
    assert_eq!(recorded.read_calls.len(), 1);
    assert_eq!(
        recorded.read_calls[0]
            .resource_identity
            .as_ref()
            .unwrap()
            .encoded_identity,
        "identity:omni://server/path"
    );
}

#[tokio::test]
async fn read_returns_redirect_when_server_emits_one_with_if_match() {
    let pin = "identity:omni://server/path";
    let (backend, recorded) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Redirect {
            url: "https://signed.example/blob?sig=pinned".into(),
            headers: Vec::new(),
        },
    )
    .await;
    let result = backend
        .read(
            target(),
            ReadOptions {
                if_match: Some(pin.into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("pinned read ok");
    match result {
        ReadResult::Redirect(redirect) => {
            assert_eq!(
                redirect.response_parsing.declared_etag.as_deref(),
                Some(pin)
            );
            assert_eq!(
                redirect.response_parsing.etag_strength,
                EtagStrength::Strong
            );
            assert_eq!(redirect.response_parsing.etag_header, None);
        }
        other => panic!("expected Redirect, got {other:?}"),
    }
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.read_calls.len(), 1);
    assert_eq!(
        recorded.read_calls[0]
            .resource_identity
            .as_ref()
            .expect("resource_identity populated")
            .encoded_identity,
        pin,
    );
    assert_eq!(recorded.read_from_address_calls.len(), 1);
}

#[tokio::test]
async fn read_returns_empty_stream_for_zero_byte_object() {
    let (backend, _) =
        spawn_fake_server_with_read(WriteServerBehavior::Inline, ReadServerBehavior::Empty).await;
    let result = backend
        .read(target(), ReadOptions::default(), None)
        .await
        .expect("read ok");
    match result {
        ReadResult::Stream { mut stream, info } => {
            assert_eq!(info.size, Some(0));
            assert!(stream.next().await.is_none(), "stream must be empty");
        }
        other => panic!("expected Stream, got {other:?}"),
    }
}

/// Matching pins use the current address's bytes without a redundant version fetch.
#[tokio::test]
async fn read_with_if_match_compares_current_address_identity() {
    let (backend, recorded) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Chunks {
            payload: b"abcdef".to_vec(),
        },
    )
    .await;
    let opts = ReadOptions {
        if_match: Some("identity:omni://server/path".into()),
        ..Default::default()
    };
    let result = backend
        .read(target(), opts, None)
        .await
        .expect("if_match identity must return body");
    match result {
        ReadResult::Stream { info, .. } => {
            assert_eq!(info.etag.as_deref(), Some("identity:omni://server/path"));
        }
        other => panic!("expected Stream, got {other:?}"),
    }
    let recorded = recorded.lock().unwrap();
    assert!(recorded.read_calls.is_empty());
    assert_eq!(recorded.read_from_address_calls.len(), 1);
}

/// A missing or server-rejected identity is a failed precondition, not
/// a plain missing-address read.
#[tokio::test]
async fn read_with_rejected_if_match_identity_surfaces_precondition_failed() {
    let (backend, _) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::RejectFailedPrecondition,
    )
    .await;
    let opts = ReadOptions {
        if_match: Some("rejected-v1".into()),
        ..Default::default()
    };
    let err = backend
        .read(target(), opts, None)
        .await
        .expect_err("rejected if_match identity must surface PreconditionFailed");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::PreconditionFailed);
    assert!(matches!(
        err.context(),
        Some(ovstorage_plugin::ErrorContext::Identity { new_etag: None })
    ));
}

/// Regression guard: without if_match, the plugin uses
/// `ReadFromAddress` (the latest-version path).
#[tokio::test]
async fn read_without_if_match_uses_read_from_address() {
    let (backend, recorded) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Chunks {
            payload: b"abcdef".to_vec(),
        },
    )
    .await;
    let _ = backend
        .read(target(), ReadOptions::default(), None)
        .await
        .expect("read ok");
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.read_from_address_calls.len(), 1);
    assert!(recorded.read_calls.is_empty());
}

/// `ReadOptions.range` on a chunk-reply path must slice the bytes
/// the plugin is producing. The server only chooses inline streaming
/// for small objects, so a client-side slice is acceptable.
#[tokio::test]
async fn read_with_range_slices_chunked_body() {
    let (backend, _) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Chunks {
            payload: b"0123456789".to_vec(),
        },
    )
    .await;
    let opts = ReadOptions {
        range: Some(ByteRange {
            start: 2,
            end_inclusive: Some(5),
        }),
        ..Default::default()
    };
    let result = backend.read(target(), opts, None).await.expect("read ok");
    match result {
        ReadResult::Bytes { bytes, info } => {
            assert_eq!(&bytes[..], b"2345");
            // Info should describe the underlying object, not the slice.
            assert_eq!(info.size, Some(10));
        }
        other => panic!("expected Bytes for ranged read, got {other:?}"),
    }
}

/// `ReadOptions.range` on a redirect-reply path: the plugin returns
/// `ReadResult::Redirect` unchanged — the host is responsible for
/// injecting the `Range:` header into the redirect request before
/// following. This test guards against the plugin double-injecting.
#[tokio::test]
async fn read_with_range_redirect_passes_through_unchanged() {
    let url = "https://signed.example/blob?sig=abc".to_string();
    let (backend, _) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Redirect {
            url: url.clone(),
            headers: vec![],
        },
    )
    .await;
    let opts = ReadOptions {
        range: Some(ByteRange {
            start: 100,
            end_inclusive: Some(199),
        }),
        ..Default::default()
    };
    let result = backend.read(target(), opts, None).await.expect("read ok");
    match result {
        ReadResult::Redirect(redirect) => {
            assert_eq!(redirect.request.url, url);
            assert!(
                redirect
                    .request
                    .headers
                    .iter()
                    .all(|(name, _)| !name.eq_ignore_ascii_case("range")),
                "plugin must NOT pre-inject Range; host owns this. got headers={:?}",
                redirect.request.headers,
            );
        }
        other => panic!("expected Redirect, got {other:?}"),
    }
}

/// Server-side NOT_FOUND on an identity read means the caller's
/// `if_match` etag/resource identity does not name readable bytes, so the
/// precondition failed.
#[tokio::test]
async fn read_with_missing_identity_surfaces_precondition_failed() {
    let (backend, _) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::RejectNotFound,
    )
    .await;
    let opts = ReadOptions {
        if_match: Some("gone".into()),
        ..Default::default()
    };
    let err = backend
        .read(target(), opts, None)
        .await
        .expect_err("missing if_match identity must surface PreconditionFailed");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::PreconditionFailed);
    assert!(matches!(
        err.context(),
        Some(ovstorage_plugin::ErrorContext::Identity { new_etag: None })
    ));
}

/// `range.end_inclusive < range.start` is an invalid range. The plugin
/// must reject it with InvalidArgument before slicing — without
/// validation, `buf[start..end_exclusive]` would panic and (under the
/// workspace's panic policy) abort the process.
#[tokio::test]
async fn read_with_inverted_range_returns_invalid_argument() {
    let (backend, _) = spawn_fake_server_with_read(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Chunks {
            payload: b"0123456789".to_vec(),
        },
    )
    .await;
    let opts = ReadOptions {
        range: Some(ByteRange {
            start: 5,
            end_inclusive: Some(2),
        }),
        ..Default::default()
    };
    let err = backend
        .read(target(), opts, None)
        .await
        .expect_err("inverted range must fail validation, not panic the slice");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::InvalidArgument);
}

/// `WriteOptions.no_overwrite = true` must be refused. The plugin
/// advertises `supports_no_overwrite_write = false` and the OvCS proto
/// has no wire field to enforce it, so silently overwriting would
/// break the caller's atomic-create guarantee.
#[tokio::test]
async fn write_refuses_no_overwrite() {
    let (backend, _) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = WriteOptions {
        if_dest: IfDestExists::Fail,
        ..Default::default()
    };
    let err = backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("write must refuse no_overwrite, not silently overwrite");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

#[tokio::test]
async fn write_stream_refuses_no_overwrite() {
    use ovstorage_plugin::BodyStream;
    let (backend, _) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = WriteOptions {
        if_dest: IfDestExists::Fail,
        ..Default::default()
    };
    let body = BodyStream::from_iter(vec![Ok(b"hello".to_vec())].into_iter());
    let err = backend
        .write_stream(target(), body, opts, None)
        .await
        .expect_err("write_stream must refuse no_overwrite");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

#[tokio::test]
async fn write_redirect_refuses_no_overwrite() {
    let (backend, _) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let opts = WriteOptions {
        if_dest: IfDestExists::Fail,
        size_hint: Some(1024),
        ..Default::default()
    };
    let err = backend
        .write_redirect(target(), opts, None)
        .await
        .expect_err("write_redirect must refuse no_overwrite");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

/// The plugin advertises `supports_recursive_list = false`, and the
/// OvCS ListStat RPC is single-level only. The host doesn't
/// post-filter recursive=true away, so the plugin must refuse with
/// Unsupported — otherwise the caller silently gets a one-level
/// enumeration in place of the full subtree.
#[tokio::test]
async fn list_refuses_recursive() {
    let (backend, _) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = ListOptions {
        recursive: true,
        ..Default::default()
    };
    let err = backend
        .list(target(), opts, None)
        .await
        .expect_err("recursive list must be refused");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

/// A live `ListStat` response is flattened frame-by-frame: the first entry is
/// available while the server stream remains open, metadata enrichment is
/// applied before that entry is yielded, and cancellation is observed before a
/// second entry already resident in the same frame can escape.
#[tokio::test]
async fn list_stream_yields_before_completion_and_cancels_between_entries() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (backend, recorded) = spawn_fake_server_with_list(frame_rx).await;
    let cancel = CancellationToken::new();
    let mut stream = backend
        .list_stream(
            target(),
            ListOptions {
                fields: InfoFields::all(),
                ..ListOptions::default()
            },
            Some(cancel.clone()),
        )
        .await
        .expect("list stream opens before the first response frame");

    frame_tx
        .send(Ok(ff::ListStatResponse {
            subfolder_addresses: Vec::new(),
            entries: vec![
                ff::ListItem {
                    resource_address: "omni://server/path/a.usd".into(),
                    resource_info: Some(fo::ResourceInfo {
                        resource_identity: Some(fo::ResourceIdentity {
                            encoded_identity: "a-etag".into(),
                        }),
                        metadata: Some(fo::Metadata {
                            data_object_size: Some(1),
                            last_modified_timestamp: None,
                        }),
                    }),
                },
                ff::ListItem {
                    resource_address: "omni://server/path/b.usd".into(),
                    resource_info: Some(fo::ResourceInfo {
                        resource_identity: Some(fo::ResourceIdentity {
                            encoded_identity: "b-etag".into(),
                        }),
                        metadata: Some(fo::Metadata {
                            data_object_size: Some(2),
                            last_modified_timestamp: None,
                        }),
                    }),
                },
            ],
        }))
        .await
        .expect("server sends the first bounded frame");

    // Keep `frame_tx` alive: the RPC has not completed, so receiving this item
    // proves the backend did not collect the server stream before yielding.
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .expect("first entry must not wait for ListStat completion")
        .expect("stream has a first entry")
        .expect("first entry succeeds");
    assert_eq!(first.address.as_str(), "omni://server/path/a.usd");
    assert_eq!(first.etag.as_deref(), Some("a-etag"));
    assert_eq!(first.modified_by.as_deref(), Some("alice@example"));

    cancel.cancel();
    let error = stream
        .next()
        .await
        .expect("cancellation is reported")
        .expect_err("the pending second entry must not escape after cancellation");
    assert_eq!(error.code(), ovstorage_plugin::ErrorCode::Cancelled);
    assert!(stream.next().await.is_none(), "cancellation is terminal");
    let mut metadata_uris: Vec<String> = recorded
        .lock()
        .unwrap()
        .get_metadata_requests
        .iter()
        .map(|request| request.uri.clone())
        .collect();
    metadata_uris.sort();
    assert_eq!(
        metadata_uris,
        ["a-etag", "omni://server/path/a.usd"],
        "the first entry reads its address and its identity; the second reads nothing"
    );
}

#[tokio::test]
async fn list_versions_uses_resource_address_for_version_address() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![
                version_info("omni://server/path?version=v2", "identity-v2", "k2"),
                version_info("omni://server/path?version=v1", "identity-v1", "k1"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let versions = collect_versions(&backend).await.expect("list_versions ok");
    assert_eq!(versions.len(), 2);
    assert_eq!(
        versions[0].address.as_str(),
        "omni://server/path?version=v2"
    );
    assert_eq!(versions[0].etag.as_deref(), Some("identity-v2"));
    assert_eq!(
        versions[1].address.as_str(),
        "omni://server/path?version=v1"
    );
}

#[tokio::test]
async fn list_versions_refuses_items_without_resource_address() {
    let mut item = version_info("omni://server/path?version=v1", "identity-v1", "k1");
    item.resource_address = None;
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![item],
        }],
        ..Default::default()
    })
    .await;
    let err = collect_versions(&backend)
        .await
        .expect_err("missing resource_address is unsupported");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

#[tokio::test]
async fn list_versions_refuses_service_rejected_version_address() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        reject_invalid_argument: true,
        ..Default::default()
    })
    .await;
    let err = collect_versions(&backend)
        .await
        .expect_err("opaque version address cannot be expanded to full history");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

#[tokio::test]
async fn get_latest_version_selects_first_item_when_newest_first() {
    let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![
                version_info("omni://server/path?version=v3", "identity-v3", "k3"),
                version_info("omni://server/path?version=v2", "identity-v2", "k2"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let latest = backend
        .get_latest_version(target(), None)
        .await
        .expect("latest ok");
    assert_eq!(latest.address.as_str(), "omni://server/path?version=v3");
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.enumerate_versions_calls.len(), 1);
    assert_eq!(
        recorded.enumerate_versions_calls[0].resource_address,
        "omni://server/path"
    );
}

#[tokio::test]
async fn get_latest_version_stats_service_rejected_version_address() {
    let address = "omni://server/path;2";
    let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
        reject_invalid_argument: true,
        ..Default::default()
    })
    .await;
    let pinned = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse(address).unwrap(),
    };
    let latest = backend
        .get_latest_version(pinned, None)
        .await
        .expect("pinned latest ok");
    assert_eq!(latest.address.as_str(), address);
    // The address the service refused to enumerate already names one version,
    // so the plain stat's answer carries it as its own pin.
    assert_eq!(
        latest.versioned_address.as_ref().map(Url::as_str),
        Some(address)
    );
    let expected_etag = format!("identity:{address}");
    assert_eq!(latest.etag.as_deref(), Some(expected_etag.as_str()));
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.enumerate_versions_calls.len(), 1);
    assert_eq!(recorded.stat_calls, 1);
}

#[tokio::test]
async fn get_latest_version_selects_last_item_when_oldest_first() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::OldestFirst as i32,
            items: vec![
                version_info("omni://server/path?version=v1", "identity-v1", "k1"),
                version_info("omni://server/path?version=v2", "identity-v2", "k2"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let latest = backend
        .get_latest_version(target(), None)
        .await
        .expect("latest ok");
    assert_eq!(latest.address.as_str(), "omni://server/path?version=v2");
}

#[tokio::test]
async fn get_latest_version_selects_max_sorting_key_when_by_key() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::ByKey as i32,
            items: vec![
                version_info("omni://server/path?version=v2", "identity-v2", "b"),
                version_info("omni://server/path?version=v3", "identity-v3", "z"),
                version_info("omni://server/path?version=v1", "identity-v1", "a"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let latest = backend
        .get_latest_version(target(), None)
        .await
        .expect("latest ok");
    assert_eq!(latest.address.as_str(), "omni://server/path?version=v3");
}

#[tokio::test]
async fn get_latest_version_refuses_unspecified_order() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::Unspecified as i32,
            items: vec![version_info(
                "omni://server/path?version=v1",
                "identity-v1",
                "k1",
            )],
        }],
        ..Default::default()
    })
    .await;
    let err = backend
        .get_latest_version(target(), None)
        .await
        .expect_err("unspecified order is unsupported");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

fn versioned_stat() -> StatOptions {
    StatOptions {
        fields: InfoFields::empty(),
        versioned_address: true,
    }
}

fn versioned_list() -> ListOptions {
    ListOptions {
        versioned_address: true,
        ..ListOptions::default()
    }
}

fn versioned_list_with_metadata() -> ListOptions {
    ListOptions {
        fields: InfoFields::all(),
        ..versioned_list()
    }
}

/// A newest-first `EnumerateVersions` answer whose winner is `winner`.
fn newest_first(winner: ver::VersionInfo) -> Vec<ver::EnumerateVersionsResponse> {
    vec![ver::EnumerateVersionsResponse {
        versions_order: ver::VersionsOrder::NewestFirst as i32,
        items: vec![winner],
    }]
}

/// An answer the picker refuses: without an order there is no way to select.
fn unspecified_order(pin: &str) -> Vec<ver::EnumerateVersionsResponse> {
    vec![ver::EnumerateVersionsResponse {
        versions_order: ver::VersionsOrder::Unspecified as i32,
        items: vec![version_info(pin, "pinned-identity", "k")],
    }]
}

/// One `ListStat` frame with a subfolder and two file entries, the shape the
/// version-pinning list tests share.
fn listing_frame() -> ff::ListStatResponse {
    ff::ListStatResponse {
        subfolder_addresses: vec![ff::FolderAddress {
            uri: "omni://server/path/sub/".into(),
        }],
        entries: ["a", "b"]
            .into_iter()
            .map(|name| ff::ListItem {
                resource_address: format!("omni://server/path/{name}.usd"),
                resource_info: Some(fo::ResourceInfo {
                    resource_identity: Some(fo::ResourceIdentity {
                        encoded_identity: format!("{name}-etag"),
                    }),
                    metadata: Some(fo::Metadata {
                        data_object_size: Some(1),
                        last_modified_timestamp: None,
                    }),
                }),
            })
            .collect(),
    }
}

/// The version answers `listing_frame`'s two files receive: distinct pins, so
/// a pin landing on the wrong entry is visible, and facts unlike the frame's
/// `<name>-etag` / size 1, so an entry still describing the head is visible.
fn pins_for_listing_frame() -> VersionServerBehavior {
    VersionServerBehavior {
        responses_by_address: vec![
            (
                "omni://server/path/a.usd".into(),
                newest_first(version_info_with_facts(
                    "omni://server/path/a.usd?version=v7",
                    "a-v7-etag",
                    "k7",
                    70,
                    1_700_000_007,
                )),
            ),
            (
                "omni://server/path/b.usd".into(),
                newest_first(version_info_with_facts(
                    "omni://server/path/b.usd?version=v2",
                    "b-v2-etag",
                    "k2",
                    20,
                    1_700_000_002,
                )),
            ),
        ],
        ..Default::default()
    }
}

/// What `list` and `list_stream` must both report for `listing_frame` under
/// `pins_for_listing_frame`: each file entry keeps its own address, carries
/// its own pin, and describes the pinned version rather than the head the
/// frame described.
fn assert_pinned_listing(items: &[ObjectInfo], recorded: &Recorded) {
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].address.as_str(), "omni://server/path/sub/");
    assert_eq!(items[0].kind, ObjectKind::Directory);
    assert!(
        items[0].versioned_address.is_none(),
        "a subfolder has no version to pin"
    );
    assert_eq!(items[1].address.as_str(), "omni://server/path/a.usd");
    assert_eq!(items[1].kind, ObjectKind::File);
    assert_eq!(items[1].etag.as_deref(), Some("a-v7-etag"));
    assert_eq!(items[1].size, Some(70));
    assert_eq!(
        items[1].mtime,
        Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_007))
    );
    assert_eq!(
        items[1].versioned_address.as_ref().map(Url::as_str),
        Some("omni://server/path/a.usd?version=v7")
    );
    assert_eq!(items[2].address.as_str(), "omni://server/path/b.usd");
    assert_eq!(items[2].kind, ObjectKind::File);
    assert_eq!(items[2].etag.as_deref(), Some("b-v2-etag"));
    assert_eq!(items[2].size, Some(20));
    assert_eq!(
        items[2].mtime,
        Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_002))
    );
    assert_eq!(
        items[2].versioned_address.as_ref().map(Url::as_str),
        Some("omni://server/path/b.usd?version=v2")
    );
    let looked_up: Vec<&str> = recorded
        .enumerate_versions_calls
        .iter()
        .map(|call| call.resource_address.as_str())
        .collect();
    assert_eq!(
        looked_up,
        ["omni://server/path/a.usd", "omni://server/path/b.usd"],
        "one lookup per file entry and none for the subfolder"
    );
}

/// Newer B versions arrive before the A identities ListStat observed. The
/// matching A versions arrive in a later frame, with different facts and pins.
fn snapshot_pins_for_listing_frame(matching_version: bool) -> VersionServerBehavior {
    let mut behavior = pins_for_listing_frame();
    if matching_version {
        for (name, (_, responses)) in ["a", "b"]
            .into_iter()
            .zip(&mut behavior.responses_by_address)
        {
            responses.extend(newest_first(version_info_with_facts(
                &format!("omni://server/path/{name}.usd?version=v1"),
                &format!("{name}-etag"),
                "k1",
                1,
                1_700_000_001,
            )));
        }
    }
    behavior
}

fn seed_newer_identity_metadata(recorded: &Arc<Mutex<Recorded>>, identity: &str) {
    recorded.lock().unwrap().metadata_by_uri.push((
        identity.to_string(),
        vec![
            ("label".into(), "newer-version".into()),
            ("modified_by".into(), "newer@example".into()),
        ],
    ));
}

fn seed_listing_snapshot_metadata(recorded: &Arc<Mutex<Recorded>>) {
    let mut seeded = Vec::new();
    for (name, newer_identity) in [("a", "a-v7-etag"), ("b", "b-v2-etag")] {
        seed_address_and_identity_metadata(
            recorded,
            &format!("omni://server/path/{name}.usd"),
            &format!("{name}-etag"),
        );
        seed_newer_identity_metadata(recorded, newer_identity);
        seeded.append(&mut recorded.lock().unwrap().metadata_by_uri);
    }
    recorded.lock().unwrap().metadata_by_uri = seeded;
}

fn assert_snapshot_listing(
    items: &[ObjectInfo],
    recorded: &Arc<Mutex<Recorded>>,
    matching_version: bool,
) {
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].kind, ObjectKind::Directory);
    assert!(items[0].versioned_address.is_none());
    assert!(items[0].user_metadata.is_none());
    for (name, item) in ["a", "b"].into_iter().zip(&items[1..]) {
        assert_eq!(
            item.address.as_str(),
            format!("omni://server/path/{name}.usd")
        );
        assert_eq!(item.kind, ObjectKind::File);
        assert_eq!(item.etag.as_deref(), Some(format!("{name}-etag").as_str()));
        assert_eq!(item.size, Some(1));
        assert_eq!(
            item.mtime,
            matching_version
                .then_some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001))
        );
        assert_eq!(
            item.versioned_address.as_ref().map(Url::as_str),
            matching_version
                .then(|| format!("omni://server/path/{name}.usd?version=v1"))
                .as_deref()
        );
        assert_layered_metadata(item);
    }
    assert_eq!(
        metadata_uris(recorded),
        [
            "a-etag",
            "b-etag",
            "omni://server/path/a.usd",
            "omni://server/path/b.usd"
        ]
    );
    assert_eq!(recorded.lock().unwrap().enumerate_versions_calls.len(), 2);
}

/// Open `list_stream` with `opts`, send `listing_frame` once the RPC is open,
/// and collect its three entries while the server stream is still live.
async fn stream_listing_frame(
    backend: &OmniverseStorageBackend,
    opts: ListOptions,
    frame_tx: ListStatSender,
) -> Vec<ObjectInfo> {
    let mut stream = backend
        .list_stream(target(), opts, None)
        .await
        .expect("list stream opens before the first response frame");
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("server sends the frame");

    // `frame_tx` stays alive: every entry below is pinned and yielded while the
    // ListStat RPC is still open.
    let mut items = Vec::new();
    for _ in 0..3 {
        let entry = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
            .await
            .expect("an entry must not wait for ListStat completion")
            .expect("stream has the entry")
            .expect("entry succeeds");
        items.push(entry);
    }
    drop(frame_tx);
    assert!(
        stream.next().await.is_none(),
        "the listing ends with the server stream"
    );
    items
}

#[tokio::test]
async fn stat_with_versioned_address_reports_latest_resource_address() {
    let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![
                version_info("omni://server/path?version=v3", "identity-v3", "k3"),
                version_info("omni://server/path?version=v2", "identity-v2", "k2"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let info = backend
        .stat(target(), versioned_stat(), None)
        .await
        .expect("stat ok");
    // The address stays the caller's; the facts and the pin are the selected
    // version's, and the pin is the server's spelling verbatim.
    assert_eq!(info.address.as_str(), "omni://server/path");
    assert_eq!(info.etag.as_deref(), Some("identity-v3"));
    assert_eq!(
        info.versioned_address.as_ref().map(Url::as_str),
        Some("omni://server/path?version=v3")
    );
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 1);
    assert_eq!(recorded.enumerate_versions_calls.len(), 1);
    assert_eq!(
        recorded.enumerate_versions_calls[0].resource_address,
        "omni://server/path"
    );
}

/// A newer head in EnumerateVersions must not replace Stat's identity while
/// the metadata read retrieves content-derived keys at that original identity.
#[tokio::test]
async fn stat_with_standard_metadata_pins_the_observed_identity_not_a_newer_head() {
    for matching_version in [true, false] {
        let mut responses = newest_first(version_info_with_facts(
            "omni://server/path?version=v9",
            "identity-v9",
            "k9",
            9_000,
            1_700_000_009,
        ));
        if matching_version {
            // A separate frame verifies that NewestFirst does not stop at B.
            responses.extend(newest_first(version_info_with_facts(
                "omni://server/path?version=v1",
                "identity:omni://server/path",
                "k1",
                42,
                1_700_000_001,
            )));
        }
        let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
            responses,
            ..Default::default()
        })
        .await;
        seed_address_and_identity_metadata(
            &recorded,
            "omni://server/path",
            "identity:omni://server/path",
        );
        seed_newer_identity_metadata(&recorded, "identity-v9");
        let info = backend
            .stat(
                target(),
                StatOptions {
                    fields: InfoFields::all(),
                    versioned_address: true,
                },
                None,
            )
            .await
            .expect("stat ok");
        assert_eq!(info.address.as_str(), "omni://server/path");
        assert_eq!(info.kind, ObjectKind::File);
        assert_eq!(info.etag.as_deref(), Some("identity:omni://server/path"));
        assert_eq!(info.size, Some(42));
        assert_eq!(
            info.mtime,
            matching_version
                .then_some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001))
        );
        assert_eq!(
            info.versioned_address.as_ref().map(Url::as_str),
            matching_version.then_some("omni://server/path?version=v1")
        );
        assert_layered_metadata(&info);
        assert_eq!(
            metadata_uris(&recorded),
            ["identity:omni://server/path", "omni://server/path"]
        );
        assert_eq!(recorded.lock().unwrap().enumerate_versions_calls.len(), 1);
    }
}

/// A selected version without `resource_info` has nothing to describe itself
/// with, so the facts `Stat` answered stand and only the pin is added.
#[tokio::test]
async fn stat_with_versioned_address_keeps_the_stat_facts_when_the_version_has_no_resource_info() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![ver::VersionInfo {
                resource_info: None,
                sorting_key: Some("k4".into()),
                resource_address: Some("omni://server/path?version=v4".into()),
            }],
        }],
        ..Default::default()
    })
    .await;
    let info = backend
        .stat(target(), versioned_stat(), None)
        .await
        .expect("stat ok");
    assert_eq!(info.address.as_str(), "omni://server/path");
    assert_eq!(info.etag.as_deref(), Some("identity:omni://server/path"));
    assert_eq!(info.size, Some(42));
    assert_eq!(
        info.versioned_address.as_ref().map(Url::as_str),
        Some("omni://server/path?version=v4")
    );
}

#[tokio::test]
async fn standard_metadata_without_an_identity_keeps_latest_pin_and_address_only_metadata() {
    for identity in [IdentityBehavior::Missing, IdentityBehavior::Empty] {
        let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
            responses: newest_first(version_info_with_facts(
                "omni://server/path?version=v2",
                "new-identity",
                "k2",
                2,
                1_700_000_002,
            )),
            ..Default::default()
        })
        .await;
        recorded.lock().unwrap().stat_identity_behavior = identity;
        let info = backend
            .stat(
                target(),
                StatOptions {
                    fields: InfoFields::all(),
                    versioned_address: true,
                },
                None,
            )
            .await
            .expect("stat succeeds without an observed identity");
        assert_eq!(info.etag.as_deref(), Some("new-identity"));
        assert_eq!(info.size, Some(2));
        assert_eq!(
            info.versioned_address.as_ref().map(Url::as_str),
            Some("omni://server/path?version=v2")
        );
        assert_eq!(metadata_uris(&recorded), ["omni://server/path"]);

        for streamed in [false, true] {
            let mut frame = listing_frame();
            for entry in &mut frame.entries {
                entry.resource_info.as_mut().unwrap().resource_identity =
                    identity.into_resource_identity("unused");
            }
            let (tx, rx) = mpsc::channel(1);
            tx.send(Ok(frame)).await.unwrap();
            drop(tx);
            let (backend, recorded) =
                spawn_fake_server_with_list_and_versions(rx, pins_for_listing_frame()).await;
            let items = if streamed {
                let stream = backend
                    .list_stream(target(), versioned_list_with_metadata(), None)
                    .await
                    .unwrap();
                ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
                    .await
                    .unwrap()
            } else {
                backend
                    .list(target(), versioned_list_with_metadata(), None)
                    .await
                    .unwrap()
            };
            assert_pinned_listing(&items, &recorded.lock().unwrap());
            assert_eq!(
                metadata_uris(&recorded),
                ["omni://server/path/a.usd", "omni://server/path/b.usd"]
            );
        }
    }
}

#[tokio::test]
async fn stat_default_makes_no_enumerate_versions_call() {
    let (backend, recorded) =
        spawn_fake_server_with_versions(VersionServerBehavior::default()).await;
    let info = backend
        .stat(target(), StatOptions::default(), None)
        .await
        .expect("stat ok");
    assert!(info.versioned_address.is_none());
    assert_eq!(recorded.lock().unwrap().enumerate_versions_calls.len(), 0);
}

#[tokio::test]
async fn stat_on_folder_with_versioned_address_makes_no_enumerate_versions_call() {
    let (backend, recorded) =
        spawn_fake_server_with_versions(VersionServerBehavior::default()).await;
    let info = backend
        .stat(
            folder_target(),
            StatOptions {
                fields: InfoFields::empty(),
                versioned_address: true,
            },
            None,
        )
        .await
        .expect("folder stat ok");
    assert_eq!(info.kind, ObjectKind::Directory);
    assert!(info.versioned_address.is_none());
    assert!(recorded.lock().unwrap().enumerate_versions_calls.is_empty());
}

#[tokio::test]
async fn stat_with_versioned_address_echoes_a_version_address_the_service_rejects() {
    let address = "omni://server/path;2";
    let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
        reject_invalid_argument: true,
        ..Default::default()
    })
    .await;
    let pinned = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse(address).unwrap(),
    };
    let info = backend
        .stat(pinned, versioned_stat(), None)
        .await
        .expect("stat of a version address ok");
    assert_eq!(info.address.as_str(), address);
    // The refusal carries no entry to describe the version with, so the
    // facts `Stat` answered stand beside the echoed pin.
    assert_eq!(info.etag.as_deref(), Some("identity:omni://server/path;2"));
    assert_eq!(info.size, Some(42));
    assert_eq!(
        info.versioned_address.as_ref().map(Url::as_str),
        Some(address)
    );
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.stat_calls, 1);
    assert_eq!(recorded.enumerate_versions_calls.len(), 1);
}

#[tokio::test]
async fn stat_with_versioned_address_on_an_object_with_no_versions_is_none() {
    let (backend, recorded) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: Vec::new(),
        ..Default::default()
    })
    .await;
    let info = backend
        .stat(target(), versioned_stat(), None)
        .await
        .expect("an object without versions still stats");
    assert!(info.versioned_address.is_none());
    assert_eq!(recorded.lock().unwrap().enumerate_versions_calls.len(), 1);
}

#[tokio::test]
async fn list_with_versioned_address_pins_each_file_entry_and_leaves_subfolders_none() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (backend, recorded) =
        spawn_fake_server_with_list_and_versions(frame_rx, pins_for_listing_frame()).await;
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("server sends the frame");
    drop(frame_tx);
    let items = backend
        .list(target(), versioned_list(), None)
        .await
        .expect("list ok");
    assert_pinned_listing(&items, &recorded.lock().unwrap());
}

#[tokio::test]
async fn list_with_standard_metadata_pins_the_observed_identities_not_newer_heads() {
    for matching_version in [true, false] {
        let (frame_tx, frame_rx) = mpsc::channel(1);
        let (backend, recorded) = spawn_fake_server_with_list_and_versions(
            frame_rx,
            snapshot_pins_for_listing_frame(matching_version),
        )
        .await;
        seed_listing_snapshot_metadata(&recorded);
        frame_tx
            .send(Ok(listing_frame()))
            .await
            .expect("server sends the frame");
        drop(frame_tx);
        let items = backend
            .list(target(), versioned_list_with_metadata(), None)
            .await
            .expect("list ok");
        assert_snapshot_listing(&items, &recorded, matching_version);
    }
}

#[tokio::test]
async fn list_with_versioned_address_fails_the_page_when_a_lookup_fails() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (backend, recorded) = spawn_fake_server_with_list_and_versions(
        frame_rx,
        VersionServerBehavior {
            responses_by_address: vec![
                (
                    "omni://server/path/a.usd".into(),
                    newest_first(version_info(
                        "omni://server/path/a.usd?version=v7",
                        "pinned-identity",
                        "k",
                    )),
                ),
                (
                    "omni://server/path/b.usd".into(),
                    unspecified_order("omni://server/path/b.usd?version=v2"),
                ),
            ],
            ..Default::default()
        },
    )
    .await;
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("server sends the frame");
    drop(frame_tx);
    let err = backend
        .list(target(), versioned_list(), None)
        .await
        .expect_err("a pin the caller paid for and did not get fails the page");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
    // The first entry's lookup succeeded; the second's is the failure.
    assert_eq!(recorded.lock().unwrap().enumerate_versions_calls.len(), 2);
}

#[tokio::test]
async fn list_stream_with_versioned_address_pins_each_file_entry_and_leaves_subfolders_none() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    let (backend, recorded) =
        spawn_fake_server_with_list_and_versions(frame_rx, pins_for_listing_frame()).await;
    let items = stream_listing_frame(&backend, versioned_list(), frame_tx).await;
    assert_pinned_listing(&items, &recorded.lock().unwrap());
}

#[tokio::test]
async fn list_stream_with_standard_metadata_pins_the_observed_identities_not_newer_heads() {
    for matching_version in [true, false] {
        let (frame_tx, frame_rx) = mpsc::channel(1);
        let (backend, recorded) = spawn_fake_server_with_list_and_versions(
            frame_rx,
            snapshot_pins_for_listing_frame(matching_version),
        )
        .await;
        seed_listing_snapshot_metadata(&recorded);
        let items = stream_listing_frame(&backend, versioned_list_with_metadata(), frame_tx).await;
        assert_snapshot_listing(&items, &recorded, matching_version);
    }
}

#[tokio::test]
async fn list_versions_items_carry_their_own_address_as_versioned_address() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![
                version_info("omni://server/path?version=v2", "identity-v2", "k2"),
                version_info("omni://server/path?version=v1", "identity-v1", "k1"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let versions = collect_versions(&backend).await.expect("list_versions ok");
    assert_eq!(versions.len(), 2);
    for item in &versions {
        assert_eq!(
            item.versioned_address.as_ref(),
            Some(&item.address),
            "{}",
            item.address
        );
    }
}

#[tokio::test]
async fn get_latest_version_carries_its_address_as_versioned_address() {
    let (backend, _) = spawn_fake_server_with_versions(VersionServerBehavior {
        responses: vec![ver::EnumerateVersionsResponse {
            versions_order: ver::VersionsOrder::NewestFirst as i32,
            items: vec![
                version_info("omni://server/path?version=v3", "identity-v3", "k3"),
                version_info("omni://server/path?version=v2", "identity-v2", "k2"),
            ],
        }],
        ..Default::default()
    })
    .await;
    let latest = backend
        .get_latest_version(target(), None)
        .await
        .expect("latest ok");
    assert_eq!(latest.address.as_str(), "omni://server/path?version=v3");
    assert_eq!(latest.versioned_address.as_ref(), Some(&latest.address));
}

/// `write_redirect` without a `size_hint` cannot produce a valid
/// `RedirectBodySource::UserBytes { len }` (the host's redirect
/// follower needs an exact byte count). Refuse rather than emit a
/// redirect with `len = u64::MAX`, which the follower would fail at
/// EOF.
#[tokio::test]
async fn write_redirect_without_size_hint_returns_unsupported() {
    let (backend, _) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let err = backend
        .write_redirect(target(), WriteOptions::default(), None)
        .await
        .expect_err("redirect with unknown size must be refused");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::Unsupported);
}

// === Etag-only if_match (the supported precondition shape) ===
//
// The SPI's `if_match` is a single opaque etag string. These tests pin
// that the etag-only precondition path is accepted (not rejected) at
// the SPI entry points.

/// Sanity guard: etag-only `if_match` is the supported precondition
/// shape and must NOT be rejected. Exercised via `delete` because that
/// path's behavior is simple (Ok on success).
#[tokio::test]
async fn delete_accepts_etag_only_if_match() {
    let (backend, _) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = DeleteOptions {
        if_match: Some("v1".into()),
    };
    backend
        .delete(target(), opts, None)
        .await
        .expect("etag-only if_match must be accepted");
}

#[tokio::test]
async fn stat_standard_metadata_populates_modified_by_and_system_metadata() {
    let (backend, _) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::None,
    )
    .await;
    let info = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat ok");
    assert_eq!(info.modified_by.as_deref(), Some("alice@example"));
    let sys = info.system_metadata.expect("system_metadata populated");
    assert_eq!(
        sys.get("modified_by").map(String::as_str),
        Some("alice@example")
    );
    assert_eq!(
        sys.get("created_by").map(String::as_str),
        Some("bob@example")
    );
    let user = info.user_metadata.expect("user_metadata populated");
    assert_eq!(
        user.get("modified_by").map(String::as_str),
        Some("alice@example")
    );
    assert_eq!(
        user.get("created_by").map(String::as_str),
        Some("bob@example")
    );
}

#[tokio::test]
async fn stat_standard_metadata_on_folder_fetches_metadata_on_the_trailing_slash_uri() {
    for target in [folder_target(), folder_target_without_slash()] {
        let (backend, recorded) = spawn_fake_server_full(
            WriteServerBehavior::Inline,
            ReadServerBehavior::Empty,
            AclResponse::None,
        )
        .await;
        let info = backend
            .stat(
                target,
                StatOptions {
                    fields: InfoFields::all(),
                    versioned_address: false,
                },
                None,
            )
            .await
            .expect("folder stat ok");
        assert_eq!(info.kind, ObjectKind::Directory);
        assert_eq!(info.modified_by.as_deref(), Some("alice@example"));
        let sys = info.system_metadata.expect("system_metadata populated");
        assert_eq!(
            sys.get("created_by").map(String::as_str),
            Some("bob@example")
        );
        let user = info.user_metadata.expect("user_metadata populated");
        assert_eq!(
            user.get("created_by").map(String::as_str),
            Some("bob@example")
        );
        // A slashless folder address is first tried as a file, whose
        // address read runs alongside Stat; only the folder read is used.
        let recorded = recorded.lock().unwrap();
        assert_eq!(
            recorded
                .get_metadata_requests
                .last()
                .map(|request| request.uri.as_str()),
            Some("omni://server/folder/")
        );
        assert!(
            recorded
                .get_metadata_requests
                .iter()
                .all(|request| request.uri.starts_with("omni://server/folder"))
        );
    }
}

/// Hold the folder probe open until its metadata request arrives. Sequential
/// reads deadlock here; both slash spellings must start the folder URI read
/// before the existence response, and probe errors retain precedence.
#[tokio::test]
async fn stat_standard_metadata_on_folder_overlaps_probe_and_metadata_read() {
    for target in [folder_target(), folder_target_without_slash()] {
        for probe_error in [
            None,
            Some(tonic::Code::NotFound),
            Some(tonic::Code::PermissionDenied),
        ] {
            let (frame_tx, frame_rx) = mpsc::channel(1);
            let (backend, recorded) = spawn_fake_server_full_with_versions_capabilities_and_list(
                WriteServerBehavior::Inline,
                ReadServerBehavior::Empty,
                if probe_error.is_some() {
                    AclResponse::RejectAll(tonic::Code::Unavailable)
                } else {
                    AclResponse::None
                },
                VersionServerBehavior::default(),
                CapabilityServerBehavior::default(),
                capabilities(),
                Some(frame_rx),
            )
            .await;
            let expected_address = target.resolved_address.clone();
            let target = target.clone();
            let stat = tokio::spawn(async move {
                backend
                    .stat(
                        target,
                        StatOptions {
                            fields: InfoFields::all(),
                            versioned_address: true,
                        },
                        None,
                    )
                    .await
            });
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    if metadata_uris(&recorded).contains(&"omni://server/folder/".into())
                        && recorded.lock().unwrap().list_stat_requests.len() == 1
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("folder metadata starts before the probe returns");
            assert!(!stat.is_finished(), "the probe still waits for a frame");
            frame_tx
                .send(match probe_error {
                    Some(code) => Err(Status::new(code, "simulated probe failure")),
                    None => Ok(ff::ListStatResponse::default()),
                })
                .await
                .expect("probe is live");
            drop(frame_tx);
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), stat)
                .await
                .expect("stat completes")
                .expect("stat task succeeds");
            if let Some(code) = probe_error {
                assert_eq!(
                    result.expect_err("probe error wins").code(),
                    match code {
                        tonic::Code::NotFound => ovstorage_plugin::ErrorCode::NotFound,
                        _ => ovstorage_plugin::ErrorCode::PermissionDenied,
                    }
                );
            } else {
                let info = result.expect("folder stat succeeds");
                assert_eq!(info.address, expected_address);
                assert_eq!(info.kind, ObjectKind::Directory);
                assert!(info.versioned_address.is_none());
                assert_eq!(info.modified_by.as_deref(), Some("alice@example"));
            }
            let stored = recorded.lock().unwrap();
            assert_eq!(stored.list_stat_requests.len(), 1);
            assert_eq!(
                stored.list_stat_requests[0].folder.as_ref().unwrap().uri,
                "omni://server/folder/"
            );
            assert!(stored.enumerate_versions_calls.is_empty());
            assert!(
                stored
                    .get_metadata_requests
                    .iter()
                    .all(|r| r.uri.starts_with("omni://server/folder"))
            );
        }
    }
}

#[tokio::test]
async fn stat_standard_metadata_on_folder_ignores_invalid_argument() {
    let (backend, recorded) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::InvalidArgument),
    )
    .await;
    let info = backend
        .stat(
            folder_target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("folder stat succeeds when standard metadata is refused");
    assert_eq!(info.kind, ObjectKind::Directory);
    assert!(info.modified_by.is_none());
    assert!(info.system_metadata.is_none());
    assert!(info.user_metadata.is_none());
    assert_eq!(recorded.lock().unwrap().get_metadata_requests.len(), 1);
}

#[tokio::test]
async fn stat_and_list_ignore_invalid_argument_from_standard_metadata_fetch() {
    let (backend, recorded) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::InvalidArgument),
    )
    .await;
    let stat = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat succeeds when standard metadata is refused");
    assert_eq!(stat.etag.as_deref(), Some("identity:omni://server/path"));
    assert!(stat.modified_by.is_none());

    let (frame_tx, frame_rx) = mpsc::channel(1);
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("send listing response");
    drop(frame_tx);
    let (backend, recorded_list) = spawn_fake_server_full_with_versions_capabilities_and_list(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::InvalidArgument),
        VersionServerBehavior::default(),
        CapabilityServerBehavior::default(),
        capabilities(),
        Some(frame_rx),
    )
    .await;
    let items = backend
        .list(
            target(),
            ListOptions {
                fields: InfoFields::all(),
                ..ListOptions::default()
            },
            None,
        )
        .await
        .expect("list succeeds when per-entry standard metadata is refused");
    assert_eq!(items.len(), 3);
    assert!(items.iter().all(|item| item.modified_by.is_none()));
    assert_eq!(recorded.lock().unwrap().get_metadata_requests.len(), 2);
    assert_eq!(recorded_list.lock().unwrap().get_metadata_requests.len(), 4);
}

#[tokio::test]
async fn other_standard_metadata_errors_still_fail_and_writes_are_unchanged() {
    let (backend, _) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::PermissionDenied),
    )
    .await;
    let error = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect_err("PermissionDenied must not be treated as absent metadata");
    assert_eq!(error.code(), ovstorage_plugin::ErrorCode::PermissionDenied);

    let (frame_tx, frame_rx) = mpsc::channel(1);
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("send listing response");
    drop(frame_tx);
    let (backend, _) = spawn_fake_server_full_with_versions_capabilities_and_list(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::PermissionDenied),
        VersionServerBehavior::default(),
        CapabilityServerBehavior::default(),
        capabilities(),
        Some(frame_rx),
    )
    .await;
    let error = backend
        .list(
            target(),
            ListOptions {
                fields: InfoFields::all(),
                ..ListOptions::default()
            },
            None,
        )
        .await
        .expect_err("PermissionDenied from per-entry metadata must fail list");
    assert_eq!(error.code(), ovstorage_plugin::ErrorCode::PermissionDenied);

    let (backend, recorded_write) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::None,
    )
    .await;
    set_update_behavior(
        &recorded_write,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::InvalidArgument),
    );
    let error = backend
        .update_metadata(
            target(),
            UpdateMetadataOptions {
                user_metadata_set: metadata_map(&[("label", "hero")]),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("InvalidArgument from metadata writes must still fail");
    assert_eq!(error.code(), ovstorage_plugin::ErrorCode::InvalidArgument);
    assert_eq!(
        recorded_write
            .lock()
            .unwrap()
            .update_metadata_requests
            .len(),
        1,
        "the write RPC still reaches the service"
    );
}

#[tokio::test]
async fn list_stream_ignores_invalid_argument_but_propagates_other_metadata_errors() {
    let (frame_tx, frame_rx) = mpsc::channel(1);
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("send listing response");
    drop(frame_tx);
    let (backend, recorded) = spawn_fake_server_full_with_versions_capabilities_and_list(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::InvalidArgument),
        VersionServerBehavior::default(),
        CapabilityServerBehavior::default(),
        capabilities(),
        Some(frame_rx),
    )
    .await;
    let mut stream = backend
        .list_stream(
            target(),
            ListOptions {
                fields: InfoFields::all(),
                ..ListOptions::default()
            },
            None,
        )
        .await
        .expect("list stream opens");
    let mut items = Vec::new();
    while let Some(item) = stream.next().await {
        items.push(item.expect("InvalidArgument means extra metadata is unavailable"));
    }
    assert_eq!(items.len(), 3);
    assert!(items.iter().all(|item| item.modified_by.is_none()));
    assert_eq!(recorded.lock().unwrap().get_metadata_requests.len(), 4);

    let (frame_tx, frame_rx) = mpsc::channel(1);
    frame_tx
        .send(Ok(listing_frame()))
        .await
        .expect("send listing response");
    drop(frame_tx);
    let (backend, _) = spawn_fake_server_full_with_versions_capabilities_and_list(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::PermissionDenied),
        VersionServerBehavior::default(),
        CapabilityServerBehavior::default(),
        capabilities(),
        Some(frame_rx),
    )
    .await;
    let mut stream = backend
        .list_stream(
            target(),
            ListOptions {
                fields: InfoFields::all(),
                ..ListOptions::default()
            },
            None,
        )
        .await
        .expect("list stream opens");
    assert!(stream.next().await.expect("subfolder is yielded").is_ok());
    let error = stream
        .next()
        .await
        .expect("metadata error is yielded")
        .expect_err("PermissionDenied must fail the stream");
    assert_eq!(error.code(), ovstorage_plugin::ErrorCode::PermissionDenied);
    assert!(stream.next().await.is_none(), "failed stream is terminated");
}

fn standard_metadata_requests() -> [(InfoFields, bool); 6] {
    [
        (InfoFields::empty(), false),
        (
            InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG,
            false,
        ),
        (InfoFields::CONTENT_TYPE, false),
        (InfoFields::USER_METADATA, true),
        (InfoFields::MODIFIED_BY, true),
        (InfoFields::SYSTEM_METADATA, true),
    ]
}

#[tokio::test]
async fn stat_fetches_standard_metadata_only_for_fields_it_supplies() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    for (fields, fetch) in standard_metadata_requests() {
        for (address, reads) in [(target(), 2), (folder_target(), 1)] {
            recorded.lock().unwrap().get_metadata_requests.clear();
            let opts = StatOptions {
                fields,
                ..Default::default()
            };
            let info = backend.stat(address, opts, None).await.expect("stat ok");
            assert_eq!(info.modified_by.is_some(), fetch, "{fields:?}");
            assert_eq!(info.system_metadata.is_some(), fetch, "{fields:?}");
            assert_eq!(info.user_metadata.is_some(), fetch, "{fields:?}");
            assert_eq!(
                recorded.lock().unwrap().get_metadata_requests.len(),
                if fetch { reads } else { 0 },
                "{fields:?} at {}",
                info.address
            );
        }
    }
}

#[tokio::test]
async fn listings_fetch_standard_metadata_only_for_fields_it_supplies() {
    for (fields, fetch) in standard_metadata_requests() {
        for streamed in [false, true] {
            let (tx, rx) = mpsc::channel(1);
            let (backend, recorded) = spawn_fake_server_with_list(rx).await;
            let opts = ListOptions {
                fields,
                ..Default::default()
            };
            let items = if streamed {
                stream_listing_frame(&backend, opts, tx).await
            } else {
                tx.send(Ok(listing_frame())).await.unwrap();
                drop(tx);
                backend.list(target(), opts, None).await.expect("list ok")
            };
            assert_eq!(items.len(), 3);
            assert_eq!(
                recorded.lock().unwrap().get_metadata_requests.len(),
                if fetch { 4 } else { 0 },
                "{fields:?}, streamed={streamed}"
            );
        }
    }
}

#[tokio::test]
async fn check_access_grants_when_acl_lists_read_and_write() {
    let (backend, _) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::Acl(vec!["read", "write"]),
    )
    .await;
    let decision: AccessDecision = backend
        .check_access(
            target(),
            AccessOps {
                read: true,
                write: true,
                update_metadata: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("check_access ok");
    assert!(decision.allowed);
    assert_eq!(decision.denied_ops, AccessOps::default());
    assert!(decision.reason.is_none());
}

#[tokio::test]
async fn check_access_denies_delete_without_admin() {
    let (backend, _) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::Acl(vec!["read", "write"]),
    )
    .await;
    let decision = backend
        .check_access(
            target(),
            AccessOps {
                read: true,
                delete: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("check_access ok");
    assert!(!decision.allowed);
    assert_eq!(
        decision.denied_ops,
        AccessOps {
            delete: true,
            ..Default::default()
        }
    );
    assert!(decision.reason.is_some());
}

#[tokio::test]
async fn check_access_grants_all_when_acl_absent() {
    let (backend, _) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::OtherKey,
    )
    .await;
    let decision = backend
        .check_access(
            target(),
            AccessOps {
                read: true,
                write: true,
                delete: true,
                update_metadata: true,
            },
            None,
        )
        .await
        .expect("check_access ok");
    assert!(decision.allowed);
    assert_eq!(decision.denied_ops, AccessOps::default());
}

#[tokio::test]
async fn check_access_stats_target_before_acl_lookup() {
    let (backend, recorded) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::OtherKey,
    )
    .await;
    let err = backend
        .check_access(
            missing_target(),
            AccessOps {
                read: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("missing target must not be granted by empty metadata");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::NotFound);
    assert_eq!(recorded.lock().unwrap().stat_calls, 1);
}

/// `check_access` reads `acl` at the caller's address and at the identity
/// `Stat` returned, where post-commit annotations land; the identity's value
/// wins. A non-list `acl` grants nothing, which makes the winner observable.
#[tokio::test]
async fn check_access_reads_acl_at_identity_over_address() {
    let (backend, recorded) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::OtherKey,
    )
    .await;
    recorded.lock().unwrap().metadata_by_uri = vec![(
        "identity:omni://server/path".to_string(),
        vec![("acl".to_string(), "not-a-list".to_string())],
    )];
    let decision = backend
        .check_access(
            target(),
            AccessOps {
                read: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("check_access ok");
    assert!(
        !decision.allowed,
        "the acl stored at the committed identity must be seen"
    );
    let mut uris: Vec<String> = recorded
        .lock()
        .unwrap()
        .get_metadata_requests
        .iter()
        .map(|r| r.uri.clone())
        .collect();
    uris.sort();
    assert_eq!(
        uris,
        vec![
            "identity:omni://server/path".to_string(),
            "omni://server/path".to_string()
        ]
    );
}

/// With no identity from `Stat`, `check_access` reads `acl` only at the
/// caller's address, the same degradation as `stat` and list.
#[tokio::test]
async fn check_access_without_identity_reads_only_address() {
    for identity_behavior in [IdentityBehavior::Missing, IdentityBehavior::Empty] {
        let (backend, recorded) = spawn_fake_server_full(
            WriteServerBehavior::Inline,
            ReadServerBehavior::Empty,
            AclResponse::OtherKey,
        )
        .await;
        {
            let mut recorded = recorded.lock().unwrap();
            recorded.stat_identity_behavior = identity_behavior;
            recorded.metadata_by_uri = vec![(
                "omni://server/path".to_string(),
                vec![("acl".to_string(), "not-a-list".to_string())],
            )];
        }
        let decision = backend
            .check_access(
                target(),
                AccessOps {
                    read: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("check_access ok");
        assert!(
            !decision.allowed,
            "{identity_behavior:?}: address acl applies"
        );
        let uris: Vec<String> = recorded
            .lock()
            .unwrap()
            .get_metadata_requests
            .iter()
            .map(|r| r.uri.clone())
            .collect();
        assert_eq!(
            uris,
            vec!["omni://server/path".to_string()],
            "{identity_behavior:?}"
        );
    }
}

#[tokio::test]
async fn update_metadata_readback_still_fails_on_invalid_argument() {
    let (backend, recorded) = spawn_fake_server_full(
        WriteServerBehavior::Inline,
        ReadServerBehavior::Empty,
        AclResponse::RejectAll(tonic::Code::InvalidArgument),
    )
    .await;
    let mut opts = UpdateMetadataOptions::default();
    opts.user_metadata_set.insert("label".into(), "hero".into());

    let error = backend
        .update_metadata(target(), opts, None)
        .await
        .expect_err("InvalidArgument on the post-write metadata read-back must fail");
    assert_eq!(error.code(), ovstorage_plugin::ErrorCode::InvalidArgument);
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.update_metadata_requests.len(), 1);
    assert_eq!(
        recorded.get_metadata_requests.len(),
        1,
        "the successful metadata write must be followed by the failing read-back"
    );
}

#[tokio::test]
async fn update_metadata_returns_refreshed_info_with_user_metadata() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let mut opts = UpdateMetadataOptions::default();
    opts.user_metadata_set.insert("label".into(), "hero".into());
    opts.user_metadata_remove.push("obsolete".into());
    let info = backend
        .update_metadata(target(), opts, None)
        .await
        .expect("update_metadata ok");
    assert_eq!(info.size, Some(42));
    assert_eq!(info.etag.as_deref(), Some("identity:omni://server/path"));
    let user = info.user_metadata.expect("user metadata returned");
    assert_eq!(user.get("label").map(String::as_str), Some("hero"));
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.update_metadata_requests.len(), 1);
    assert_eq!(
        recorded.update_metadata_requests[0]
            .expected_etag
            .as_deref(),
        None
    );
    assert_eq!(recorded.delete_metadata_requests.len(), 1);
    assert_eq!(
        recorded.delete_metadata_requests[0]
            .expected_etag
            .as_deref(),
        None
    );
}

/// End-to-end smoke for the `client_credentials` OAuth grant: stand up a
/// mock OIDC IDP that serves `/api/v1/auth-config`, the OIDC discovery
/// document, and a `/token` endpoint; call `build_auth_state` with
/// `client_id`/`client_secret` credentials; verify the grant drove
/// through to the IDP and installed an access token. Then wire the
/// resulting `DiscoveryState` into a duplex tonic channel + stat an
/// object to prove the bearer-equipped state really works for real RPCs.
#[tokio::test]
async fn client_credentials_e2e() {
    use ovstorage_plugin::{ConnectionRequest, SecretBundle, SecretBytes, SecretValue};
    use ovstorage_plugin_services_client::config as plugin_config;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // ---- Mock OIDC / discovery HTTP server. -------------------------------
    let idp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp.local_addr().unwrap();
    let idp_base = format!("http://{idp_addr}");
    let token_endpoint = format!("{idp_base}/token");
    let auth_config_body = serde_json::json!({
        "openid_configuration": format!("{idp_base}/.well-known/openid-configuration"),
        "clients": {
            "default": {
                "client_id": "ignored-default-config-client",
                "scope": "storage.read"
            }
        }
    })
    .to_string();
    let oidc_body = serde_json::json!({
        "issuer": idp_base,
        "token_endpoint": token_endpoint,
    })
    .to_string();
    let token_body = r#"{"access_token":"e2e-access","token_type":"Bearer","expires_in":300}"#;
    let captured_form: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_for_task = Arc::clone(&captured_form);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = idp.accept().await else {
                return;
            };
            let captured = Arc::clone(&captured_for_task);
            let auth_config_body = auth_config_body.clone();
            let oidc_body = oidc_body.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0usize;
                let mut content_length: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    if total >= buf.len() {
                        break;
                    }
                    let n = match sock.read(&mut buf[total..]).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    total += n;
                    if header_end.is_none()
                        && let Some(idx) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(idx + 4);
                        let header_str = String::from_utf8_lossy(&buf[..idx]).to_string();
                        for line in header_str.lines() {
                            if let Some(value) = line
                                .strip_prefix("Content-Length:")
                                .or_else(|| line.strip_prefix("content-length:"))
                            {
                                content_length = value.trim().parse().ok();
                            }
                        }
                    }
                    if let Some(hend) = header_end {
                        if matches!(content_length, Some(cl) if total >= hend + cl) {
                            break;
                        }
                        if content_length.is_none() {
                            // GET with no body; we're done.
                            break;
                        }
                    }
                }
                let request_str = String::from_utf8_lossy(&buf[..total]).into_owned();
                let first_line = request_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let (status, body) = if path.starts_with("/api/v1/auth-config") {
                    (200, auth_config_body)
                } else if path.starts_with("/.well-known/openid-configuration") {
                    (200, oidc_body)
                } else if path.starts_with("/token") && method == "POST" {
                    let header_end = header_end.unwrap_or(total);
                    let body = String::from_utf8_lossy(&buf[header_end..total]).into_owned();
                    captured.lock().unwrap().push(body);
                    (200, token_body.to_string())
                } else {
                    (404, "{}".into())
                };
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: \
                     {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // ---- Drive build_auth_state through the client_credentials path. ------
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "client_id".into(),
        SecretValue::Bytes(SecretBytes(b"e2e-client".to_vec())),
    );
    credentials.fields.insert(
        "client_secret".into(),
        SecretValue::Bytes(SecretBytes(b"e2e-secret".to_vec())),
    );
    let request = ConnectionRequest {
        backend_kind: plugin_config::KIND.into(),
        display_name: Some("e2e-client-credentials".into()),
        config: std::collections::HashMap::new(),
        credentials,
        persist: false,
    };
    let (state, auth_state) = build_auth_state(Some(idp_base.as_str()), &request)
        .await
        .expect("build_auth_state should succeed against mock IDP");
    match auth_state {
        ovstorage_plugin::ConnectionAuthState::Authenticated { .. } => {}
        other => panic!("expected Authenticated, got {other:?}"),
    }
    assert_eq!(
        state.access_token().await.as_deref(),
        Some("e2e-access"),
        "access token must be installed from the token endpoint",
    );
    assert_eq!(
        state.client_credentials().await,
        Some(("e2e-client".into(), "e2e-secret".into())),
        "client_credentials must be cached on the state for future refresh",
    );
    let forms = captured_form.lock().unwrap().clone();
    assert_eq!(forms.len(), 1, "exactly one /token POST");
    let pairs: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(forms[0].as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        pairs.get("grant_type").map(String::as_str),
        Some("client_credentials"),
    );
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some("e2e-client")
    );
    assert_eq!(
        pairs.get("client_secret").map(String::as_str),
        Some("e2e-secret"),
    );

    // ---- Wire the authenticated state into a duplex transport + stat. -----
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let service = FakeFileObjectService {
        behavior: Arc::new(Mutex::new(WriteServerBehavior::Inline)),
        read_behavior: Arc::new(Mutex::new(ReadServerBehavior::Empty)),
        capability_behavior: Arc::new(Mutex::new(CapabilityServerBehavior::default())),
        recorded: recorded.clone(),
    };
    let (client, server) = tokio::io::duplex(64 * 1024);
    let mut server_io = Some(server);
    let server_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(fo::file_object_service_server::FileObjectServiceServer::new(service))
            .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(
                server_io.take().unwrap(),
            )))
            .await
            .ok();
    });
    let mut client_io = Some(client);
    let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_| {
            let io = client_io.take().expect("connector called twice");
            async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(io)) }
        }))
        .await
        .expect("duplex connect");
    let transport = OmniverseStorageTransport::with_channel(channel, state);
    let backend = OmniverseStorageBackend::new(idp_base.clone(), capabilities(), transport);
    let info = backend
        .stat(target(), StatOptions::default(), None)
        .await
        .expect("stat must succeed using the access token from client_credentials grant");
    assert_eq!(info.size, Some(42));
    drop(server_task);
    let _ = recorded;
}

fn dest_target() -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/dest").unwrap(),
    }
}

/// CopyRequest.source_resource_identity is REQUIRED by the proto and
/// must be a server-issued opaque identity (the server tries to
/// recover the URL via url_from_identity, so a raw URL would fail).
/// When the caller doesn't supply if_match, the plugin must Stat the
/// source first to get a valid identity.
#[tokio::test]
async fn copy_without_if_match_stats_source_for_identity() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    backend
        .copy(target(), dest_target(), CopyOptions::default(), None)
        .await
        .expect("copy ok");
    let recorded = recorded.lock().unwrap();
    assert!(
        recorded.stat_calls >= 1,
        "without if_match, plugin must Stat source for identity (stat_calls={})",
        recorded.stat_calls,
    );
    assert_eq!(recorded.copy_requests.len(), 1);
    let identity = recorded.copy_requests[0]
        .source_resource_identity
        .as_ref()
        .expect("source_resource_identity must be populated")
        .encoded_identity
        .as_str();
    assert!(
        identity.starts_with("identity:"),
        "source_resource_identity must come from Stat (got {identity:?})",
    );
    assert_ne!(
        identity, "omni://server/path",
        "source_resource_identity must NOT be the raw URL",
    );
}

/// When `if_source` is supplied, it is already the Storage API source
/// ResourceIdentity. The plugin must pass it straight through and skip
/// the source Stat.
#[tokio::test]
async fn copy_with_if_source_uses_identity_directly() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = CopyOptions {
        if_source: Some("source-etag-v1".into()),
        ..Default::default()
    };
    backend
        .copy(target(), dest_target(), opts, None)
        .await
        .expect("copy with if_source must succeed");
    let recorded = recorded.lock().unwrap();
    assert_eq!(
        recorded.stat_calls, 0,
        "if_source already supplies the source ResourceIdentity; source Stat must be skipped",
    );
    assert_eq!(recorded.copy_requests.len(), 1);
    let identity = recorded.copy_requests[0]
        .source_resource_identity
        .as_ref()
        .expect("source_resource_identity must be populated")
        .encoded_identity
        .as_str();
    assert_eq!(
        identity, "source-etag-v1",
        "copy must use the caller-supplied source identity",
    );
    assert!(
        recorded.copy_requests[0].previous_version.is_none(),
        "SPI's if_source is a source precondition; previous_version (destination) must stay unset",
    );
}

/// CopyRequest.previous_version is the destination-side optimistic
/// lock. The source side is always source_resource_identity.
#[tokio::test]
async fn copy_with_if_dest_match_etag_puts_etag_on_previous_version() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = CopyOptions {
        if_source: Some("source-etag-v1".into()),
        if_dest: IfDestExists::MatchEtag("dest-etag-v1".into()),
        ..Default::default()
    };
    backend
        .copy(target(), dest_target(), opts, None)
        .await
        .expect("copy with destination precondition must succeed");
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.copy_requests.len(), 1);
    let req = &recorded.copy_requests[0];
    assert_eq!(
        req.source_resource_identity
            .as_ref()
            .expect("source_resource_identity must be populated")
            .encoded_identity,
        "source-etag-v1",
    );
    assert_eq!(
        req.previous_version
            .as_ref()
            .expect("previous_version must carry destination precondition")
            .encoded_identity,
        "dest-etag-v1",
    );
}

/// If the server rejects the supplied source identity as missing or
/// otherwise invalid, surface the source precondition failure as
/// `PreconditionFailed`.
#[tokio::test]
async fn copy_with_rejected_if_source_identity_surfaces_precondition_failed() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = CopyOptions {
        if_source: Some("rejected-v1".into()),
        ..Default::default()
    };
    let err = backend
        .copy(target(), dest_target(), opts, None)
        .await
        .expect_err("rejected if_source must surface PreconditionFailed");
    assert_eq!(err.code(), ovstorage_plugin::ErrorCode::PreconditionFailed);
    assert!(matches!(
        err.context(),
        Some(ovstorage_plugin::ErrorContext::Identity { new_etag: None })
    ));
    let recorded = recorded.lock().unwrap();
    assert_eq!(
        recorded.stat_calls, 0,
        "with if_source, plugin must not Stat before trying the supplied identity",
    );
    assert_eq!(recorded.copy_requests.len(), 1);
}

/// MoveRequest's `source_previous_version` is the source-side
/// precondition; `destination_previous_version` is the destination-side
/// one. SPI semantics for RenameOptions.if_match protect the source,
/// so it must land on source_previous_version.
#[tokio::test]
async fn rename_with_if_match_puts_etag_on_source_previous_version() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = RenameOptions {
        if_source: Some("src-etag".into()),
        ..Default::default()
    };
    backend
        .rename(target(), dest_target(), opts, None)
        .await
        .expect("rename ok");
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.move_requests.len(), 1);
    let req = &recorded.move_requests[0];
    let src_pv = req
        .source_previous_version
        .as_ref()
        .expect("source_previous_version must carry the if_match etag");
    assert_eq!(src_pv.encoded_identity, "src-etag");
    assert!(
        req.destination_previous_version.is_none(),
        "destination_previous_version must stay unset; SPI if_match is source-side",
    );
}

// Silence dead-code warnings for fields that exist only so the SPI
// surface compiles cleanly in tests.
#[allow(dead_code)]
fn _unused_drop() {
    let _: ChecksumSet = ChecksumSet::default();
    let _: ObjectKind = ObjectKind::File;
    let _: Bytes = Bytes::new();
    let _: ObjectInfo = ObjectInfo {
        etag_strength: Default::default(),
        address: Url::parse("a:b").unwrap(),
        kind: ObjectKind::File,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    };
    let _: AccessOps = AccessOps::default();
    let _: DeleteOptions = DeleteOptions::default();
}

/// Substitution, not modification: a caller holding a genuine multipart
/// continuation minted for `omni://server/path` presents it against the
/// authorized request address `omni://server/victim`. This direct-plugin test
/// represents an SPI caller or unsealed host; the broker's client-driven RPC
/// rejects the address substitution at its seal boundary. The plugin must still
/// make the completion — and the abort behind it — name the address
/// authorization was decided on for every supported route.
#[tokio::test]
async fn continue_write_completes_against_the_authorized_destination() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let minted_for = target();
    let authorized = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/victim").unwrap(),
    };
    let batch = backend
        .write_redirect(
            minted_for,
            WriteOptions {
                size_hint: Some(2 * 1024 * 1024),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    assert_eq!(batch.redirects.len(), 2);
    let results = RedirectResultBatch {
        results: (0..2)
            .map(|idx| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), format!("p{idx}"))],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    backend
        .continue_write(authorized, batch, results, None, None)
        .await
        .expect("continue_write ok");

    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.completed_multiparts.len(), 1);
    assert_eq!(
        recorded.completed_multiparts[0].destination_resource_address, "omni://server/victim",
        "CompleteMultipartUpload must name the authorized destination, not the continuation's"
    );
    // The server-issued upload id still rides along from the continuation —
    // it is not derivable — but it no longer chooses the object.
    assert_eq!(recorded.completed_multiparts[0].upload_id, "test-upload-id");
}

/// The aborter takes the derived destination too, not just the completions.
/// Mint for `omni://server/path`, continue against `omni://server/victim`, and
/// force a part failure — the recorded abort must name the authorized address.
#[tokio::test]
async fn continue_write_aborts_against_the_authorized_destination() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let authorized = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/victim").unwrap(),
    };
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(2 * 1024 * 1024),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: vec![
            RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), "p0".into())],
                captured_body: Vec::new(),
            },
            RedirectResult {
                status_code: 503,
                captured_headers: Vec::new(),
                captured_body: Vec::new(),
            },
        ],
    };
    backend
        .continue_write(authorized, batch, results, None, None)
        .await
        .expect_err("a failed part must surface as an error");
    // No sleep: `abort_now().await` is awaited inline before `continue_write`
    // returns, so the recording is already complete here.
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.aborted_multiparts.len(), 1);
    assert_eq!(
        recorded.aborted_multiparts[0].destination_resource_address, "omni://server/victim",
        "the abort must name the authorized destination, not the continuation's"
    );
    assert_eq!(recorded.completed_multiparts.len(), 0);
}

/// The single-redirect branch substitutes the destination too, and only the
/// multipart branch was covered.
#[tokio::test]
async fn continue_write_single_redirect_completes_against_the_authorized_destination() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let authorized = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/victim").unwrap(),
    };
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), "remote-etag".into())],
            captured_body: Vec::new(),
        }],
    };
    backend
        .continue_write(authorized, batch, results, None, None)
        .await
        .expect("continue_write ok");

    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.completed_redirects.len(), 1);
    assert_eq!(
        recorded.completed_redirects[0].destination_resource_address, "omni://server/victim",
        "CompleteRedirectUpload must name the authorized destination"
    );
}

/// Substitution, not modification: a genuine multipart continuation for the
/// authorized object, whose reserved attribution key names someone else. The
/// commit stashes the continuation's metadata through the metadata service, so
/// a host assertion on the request has to win over what travelled.
///
/// Shaped so only that assertion can catch it — same object, same upload id,
/// same part count, so the address derivation and the count check are both
/// satisfied by the input.
#[tokio::test]
async fn continue_write_stashes_the_asserted_writer_over_the_continuations() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let mut planted = std::collections::HashMap::new();
    planted.insert(
        "ovstorage_modified_by".to_string(),
        "impersonated-principal".to_string(),
    );
    planted.insert("author".to_string(), "unreserved".to_string());
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(2 * 1024 * 1024),
                user_metadata: Some(planted),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    assert_eq!(batch.redirects.len(), 2);
    let results = RedirectResultBatch {
        results: (0..2)
            .map(|idx| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), format!("p{idx}"))],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    backend
        .continue_write(target(), batch, results, Some("alice@example.com"), None)
        .await
        .expect("continue_write ok");

    let recorded = recorded.lock().unwrap();
    let stashed: std::collections::HashMap<&str, Option<&str>> = recorded
        .update_metadata_requests
        .iter()
        .map(|request| {
            (
                request.user_metadata_key.as_str(),
                request
                    .user_metadata
                    .as_ref()
                    .and_then(|value| match value.kind.as_ref() {
                        Some(
                            ovstorage_services_protos::google::protobuf::value::Kind::StringValue(
                                s,
                            ),
                        ) => Some(s.as_str()),
                        _ => None,
                    }),
            )
        })
        .collect();
    assert!(
        !stashed.is_empty(),
        "the commit must have stashed something to assert about"
    );
    assert_eq!(
        stashed.get("ovstorage_modified_by").copied().flatten(),
        Some("alice@example.com"),
        "the asserted writer must be what the commit stashes"
    );
    assert_eq!(
        stashed.get("author").copied().flatten(),
        Some("unreserved"),
        "unreserved caller metadata must still be stashed"
    );
}

/// With no host assertion — a direct Stack, or a branch composed not to
/// attribute — the continuation's metadata is stashed exactly as it arrived.
/// Pins the decision that the plugin does not derive attribution for itself.
#[tokio::test]
async fn continue_write_without_an_assertion_stashes_the_continuations_metadata() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let mut planted = std::collections::HashMap::new();
    planted.insert(
        "ovstorage_modified_by".to_string(),
        "impersonated-principal".to_string(),
    );
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(2 * 1024 * 1024),
                user_metadata: Some(planted),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: (0..2)
            .map(|idx| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), format!("p{idx}"))],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect("continue_write ok");

    let recorded = recorded.lock().unwrap();
    assert_eq!(
        recorded.update_metadata_requests.len(),
        1,
        "exactly the continuation's one key"
    );
    let request = &recorded.update_metadata_requests[0];
    assert_eq!(request.user_metadata_key, "ovstorage_modified_by");
    let value = match request
        .user_metadata
        .as_ref()
        .and_then(|value| value.kind.as_ref())
    {
        Some(ovstorage_services_protos::google::protobuf::value::Kind::StringValue(s)) => {
            s.as_str()
        }
        other => panic!("expected a string metadata value, got {other:?}"),
    };
    assert_eq!(
        value, "impersonated-principal",
        "with no assertion the continuation's value stands, unchanged and not blanked"
    );
}

// ---------------------------------------------------------------------------
// Post-commit user-metadata stash: PartialCompletion propagation.
//
// `stash_user_metadata` runs after the object bytes have committed, at three
// call sites (inline write, single-redirect completion, multipart completion).
// It used to return `()` and discard every failure, so a write whose metadata
// was lost reported `Ok`. Each site is driven separately below: mutating one
// proves nothing about the other two.
// ---------------------------------------------------------------------------

fn metadata_map(pairs: &[(&str, &str)]) -> ovstorage_plugin::UserMetadata {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn set_update_behavior(recorded: &Arc<Mutex<Recorded>>, behavior: UpdateMetadataBehavior) {
    recorded.lock().unwrap().update_metadata_behavior = behavior;
}

/// Assert the error is the partial-completion an after-commit metadata failure
/// must produce, including the payload a caller acts on.
fn assert_metadata_partial_completion(
    err: &ovstorage_plugin::Error,
    expected_outcome: ovstorage_plugin::StageOutcome,
) {
    use ovstorage_plugin::{ErrorCode, ErrorContext, PartialStage, RollbackEffect};
    assert_eq!(
        err.code(),
        ErrorCode::PartialCompletion,
        "expected PartialCompletion, got {err:?}",
    );
    // Non-retryable is the property the whole design turns on: a retry here
    // re-uploads an object that is already committed.
    assert!(!err.code().retryable());
    match err.context() {
        Some(ErrorContext::Partial {
            completed,
            failed,
            failed_outcome,
            rollback,
        }) => {
            assert_eq!(*completed, PartialStage::ObjectData);
            assert_eq!(*failed, PartialStage::UserMetadata);
            assert_eq!(*failed_outcome, expected_outcome);
            // Undoing the committed stage would delete the object the caller
            // asked for — the opposite of the emulated-rename case.
            assert_eq!(*rollback, RollbackEffect::DestroysRequestedWork);
        }
        other => panic!("expected a Partial context, got {other:?}"),
    }
    let next = err.next_action().expect("a next_action hint is attached");
    // Deliberately NOT "the hint names update_metadata": the hint for keys the
    // service refused as unimplemented must not promise that call will work,
    // because it issues the very RPC that just refused them. The universal
    // property is the one below; the per-cause remedy is asserted on typed
    // values in the backend's own unit tests.
    assert!(
        next.contains("Do not re-issue the write"),
        "every hint must steer away from re-issuing the committed write, got {next:?}",
    );
    assert!(
        next.contains("committed and readable"),
        "every hint must say the object is durable, got {next:?}",
    );
}

// --- Site 1: inline write --------------------------------------------------

#[tokio::test]
async fn inline_write_reports_partial_completion_when_metadata_stash_fails() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("label", "hero")])),
        ..Default::default()
    };
    let err = backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("a lost metadata patch must not report success");
    // A refusal that is not `Unimplemented` may still have applied — a lost
    // response is indistinguishable from a refusal from the client side.
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::Unknown);
    // The bytes really did commit: the stash runs only after the server has
    // returned `ResourceInfo`, so a stash attempt at all proves the write
    // finished. (The fake records no inline write — `Recorded` has no field
    // for one — so this is established by control flow, not by a recording.)
    assert!(
        !recorded.lock().unwrap().update_metadata_requests.is_empty(),
        "the stash must have been attempted after the commit",
    );
}

/// The honest input. Red-green gives the hostile case by construction and
/// never prompts for this one, which is where the blast radius is: every
/// ordinary write carrying metadata goes through the propagation added above.
#[tokio::test]
async fn inline_write_with_user_metadata_still_succeeds_and_stores_it() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("label", "hero"), ("shot", "0420")])),
        ..Default::default()
    };
    backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect("a normal write carrying user metadata must still succeed");

    let stored = recorded.lock().unwrap();
    let keys: Vec<&str> = stored
        .update_metadata_requests
        .iter()
        .map(|r| r.user_metadata_key.as_str())
        .collect();
    assert!(keys.contains(&"label"), "keys actually stashed: {keys:?}");
    assert!(keys.contains(&"shot"), "keys actually stashed: {keys:?}");
}

/// The metadata must be *readable afterwards*, not merely dispatched — the
/// assertion above is about the RPCs, this one about the resulting state.
#[tokio::test]
async fn user_metadata_written_inline_reads_back_from_stat() {
    let (backend, _recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("label", "hero")])),
        ..Default::default()
    };
    backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect("write ok");
    let info = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat ok");
    let user = info.user_metadata.expect("user_metadata populated");
    assert_eq!(
        user.get("label").map(String::as_str),
        Some("hero"),
        "the metadata a successful write reported must be readable afterwards",
    );
}

// --- Site 2: single-redirect completion ------------------------------------

async fn drive_single_redirect(
    backend: &OmniverseStorageBackend,
    user_metadata: Option<ovstorage_plugin::UserMetadata>,
) -> ovstorage_plugin::Result<WriteStep> {
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                user_metadata,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), "remote-etag".into())],
            captured_body: Vec::new(),
        }],
    };
    backend
        .continue_write(target(), batch, results, None, None)
        .await
}

#[tokio::test]
async fn single_redirect_completion_reports_partial_completion_when_metadata_stash_fails() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let err = drive_single_redirect(&backend, Some(metadata_map(&[("label", "hero")])))
        .await
        .expect_err("a lost metadata patch must not report success");
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::Unknown);
    // The upload really was completed before the stash failed.
    assert_eq!(recorded.lock().unwrap().completed_redirects.len(), 1);
}

#[tokio::test]
async fn single_redirect_completion_with_user_metadata_still_succeeds() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let step = drive_single_redirect(&backend, Some(metadata_map(&[("label", "hero")])))
        .await
        .expect("a normal redirect completion carrying metadata must succeed");
    assert!(matches!(step, WriteStep::Done(_)), "got {step:?}");
    let stored = recorded.lock().unwrap();
    assert!(
        stored
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == "label"),
        "the metadata riding the continuation must be stashed",
    );
}

// --- Site 3: multipart completion ------------------------------------------

async fn drive_multipart(
    backend: &OmniverseStorageBackend,
    user_metadata: Option<ovstorage_plugin::UserMetadata>,
) -> ovstorage_plugin::Result<WriteStep> {
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                user_metadata,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: batch
            .redirects
            .iter()
            .map(|_| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), "part-etag".into())],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    backend
        .continue_write(target(), batch, results, None, None)
        .await
}

#[tokio::test]
async fn multipart_completion_reports_partial_completion_when_metadata_stash_fails() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let err = drive_multipart(&backend, Some(metadata_map(&[("label", "hero")])))
        .await
        .expect_err("a lost metadata patch must not report success");
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::Unknown);
    // The multipart upload was committed, not aborted: the stash runs after
    // the aborter is disarmed, so this really is a post-commit failure.
    let stored = recorded.lock().unwrap();
    assert_eq!(stored.completed_multiparts.len(), 1);
    assert!(
        stored.aborted_multiparts.is_empty(),
        "a post-commit metadata failure must not abort the committed upload",
    );
}

#[tokio::test]
async fn multipart_completion_with_user_metadata_still_succeeds() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let step = drive_multipart(&backend, Some(metadata_map(&[("label", "hero")])))
        .await
        .expect("a normal multipart completion carrying metadata must succeed");
    assert!(matches!(step, WriteStep::Done(_)), "got {step:?}");
    assert!(
        recorded
            .lock()
            .unwrap()
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == "label"),
    );
}

// --- Payload discrimination ------------------------------------------------

/// `Unimplemented` is the server refusing to implement the call for the keys it
/// names, so those keys definitively did not apply and re-issuing them repeats
/// the refusal. Any other failure may be a lost response over a request that
/// did apply. The two must not report the same outcome — `NotApplied` is what
/// tells a caller the failed keys really did not land, and the remedy attached
/// to it says re-issuing cannot help rather than that it will.
#[tokio::test]
async fn an_unimplemented_metadata_service_reports_not_applied() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Unimplemented),
    );
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("label", "hero")])),
        ..Default::default()
    };
    let err = backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("metadata that can never be stored must not report success");
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::NotApplied);
}

/// A map can be partially applied — one RPC per key, and some succeed. The
/// payload reports this per stash, not per key: `failed: UserMetadata` means
/// *at least one* key did not apply. Pinned so the contract in the doc comment
/// cannot drift from the behaviour.
#[tokio::test]
async fn a_partially_applied_map_still_reports_one_partial_completion() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::FailKeys(vec!["shot".into()], tonic::Code::Internal),
    );
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("label", "hero"), ("shot", "0420")])),
        ..Default::default()
    };
    let err = backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("one failed key must still fail the stash");
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::Unknown);

    // And the key that *did* apply was really stored — the error does not mean
    // "none of them landed", which is what the doc comment warns about.
    // Asserted against the service's resulting STATE, not against the recorder:
    // the fake records every request before deciding whether to fail it, so a
    // recorder assertion would pass even if nothing were stored.
    let info = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat ok");
    let user = info.user_metadata.expect("user_metadata populated");
    assert_eq!(
        user.get("label").map(String::as_str),
        Some("hero"),
        "the key that succeeded must really be stored: {user:?}",
    );
    assert!(
        !user.contains_key("shot"),
        "the refused key must NOT be stored: {user:?}",
    );
}

/// A mixed run: one key stored, the rest refused `Unimplemented`. The refused
/// keys can never be stored on this deployment, so the outcome is `NotApplied`
/// and the hint must not promise that `update_metadata` will fix them. This is
/// the case an earlier `failed == total` guard routed to the generic
/// "some may have applied" remedy, which would have sent an operator round a
/// loop that cannot terminate.
#[tokio::test]
async fn a_mixed_unimplemented_run_reports_not_applied_and_promises_no_retry() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::FailKeys(vec!["shot".into()], tonic::Code::Unimplemented),
    );
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("label", "hero"), ("shot", "0420")])),
        ..Default::default()
    };
    let err = backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("a key the service cannot store must not report success");

    // `Unimplemented` is definitive even when a sibling key succeeded.
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::NotApplied);

    let next = err.next_action().expect("hint");
    assert!(
        next.contains("fails the same way"),
        "the hint must say retrying cannot store these keys, got {next:?}",
    );

    // The key that could be stored really was: the error does not mean the
    // whole map was lost.
    let info = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat ok");
    let user = info.user_metadata.expect("user_metadata populated");
    assert_eq!(user.get("label").map(String::as_str), Some("hero"));
    assert!(!user.contains_key("shot"));
}

/// `opts.message` stays best-effort by contract — it is a per-operation
/// annotation a backend may drop. A write carrying only a message must still
/// succeed against a metadata service that refuses everything, or every
/// `--message` write to such a deployment becomes a hard failure.
#[tokio::test]
async fn a_message_only_write_still_succeeds_when_the_metadata_service_refuses() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let opts = WriteOptions {
        message: Some("checkpoint before lighting".into()),
        user_metadata: None,
        ..Default::default()
    };
    backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect("a dropped message must not fail a committed write");
    // The attempt was made and discarded, so this is the best-effort path and
    // not a case where nothing was tried. The key is a literal rather than
    // `MESSAGE_METADATA_KEY`: the wire spelling is the pin.
    assert!(
        recorded
            .lock()
            .unwrap()
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == "x_ov_message"),
        "the message stash must have been attempted",
    );
}

/// Every value the fake was sent for `x_ov_message`, in wire order. Each stash
/// is one `UpdateMetadata` RPC per key and the service keeps the latest, so the
/// last element is the value the object ends up with.
fn message_stash_values(recorded: &Arc<Mutex<Recorded>>) -> Vec<String> {
    recorded
        .lock()
        .unwrap()
        .update_metadata_requests
        .iter()
        .filter(|r| r.user_metadata_key == "x_ov_message")
        .map(
            |r| match r.user_metadata.as_ref().and_then(|v| v.kind.as_ref()) {
                Some(Kind::StringValue(s)) => s.clone(),
                other => panic!("expected a string metadata value, got {other:?}"),
            },
        )
        .collect()
}

/// The write options every message-precedence test sends: a caller-supplied
/// entry under the message key beside a real `message`.
fn caller_key_beside_message() -> WriteOptions {
    WriteOptions {
        user_metadata: Some(metadata_map(&[
            ("x_ov_message", "caller"),
            ("label", "hero"),
        ])),
        message: Some("real".into()),
        ..Default::default()
    }
}

/// Precedence between `message` and a caller-supplied entry under the message
/// key is the same on every backend: the caller's entry stands, because
/// `user_metadata` must be persisted while the message is droppable by
/// contract. Here that is a wire fact — the caller's `UpdateMetadata` is the
/// ONLY RPC sent for the key. The message stash is skipped outright rather
/// than sent first and overwritten, so the recorded values are exactly
/// `["caller"]`; a last-value check alone would not distinguish the two.
#[tokio::test]
async fn a_callers_entry_is_the_only_value_stashed_under_the_message_key_on_an_inline_write() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    backend
        .write(
            target(),
            b"hello".to_vec(),
            caller_key_beside_message(),
            None,
        )
        .await
        .expect("write ok");
    assert_eq!(
        message_stash_values(&recorded),
        vec!["caller".to_string()],
        "the message RPC is skipped when the caller's map carries the key"
    );
    // The caller's other key lands too: the whole map is persisted.
    assert!(
        recorded
            .lock()
            .unwrap()
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == "label"),
    );
    let info = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("stat ok");
    let user = info.user_metadata.expect("user_metadata populated");
    assert_eq!(user.get("x_ov_message").map(String::as_str), Some("caller"));
}

/// The same precedence when both fields ride a continuation through a single
/// redirect and are stashed at completion: the caller's entry is the only
/// value sent for the key.
#[tokio::test]
async fn a_callers_entry_is_the_only_value_stashed_under_the_message_key_on_a_redirect_completion()
{
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                ..caller_key_beside_message()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), "remote-etag".into())],
            captured_body: Vec::new(),
        }],
    };
    let step = backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect("continue_write ok");
    assert!(matches!(step, WriteStep::Done(_)), "got {step:?}");
    assert_eq!(
        message_stash_values(&recorded),
        vec!["caller".to_string()],
        "the message RPC is skipped when the caller's map carries the key"
    );
}

/// And through a multipart upload, whose completion is the third stash site:
/// again exactly one value for the key, the caller's.
#[tokio::test]
async fn a_callers_entry_is_the_only_value_stashed_under_the_message_key_on_a_multipart_completion()
{
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                ..caller_key_beside_message()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: batch
            .redirects
            .iter()
            .map(|_| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), "part-etag".into())],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    let step = backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect("continue_write ok");
    assert!(matches!(step, WriteStep::Done(_)), "got {step:?}");
    assert_eq!(
        message_stash_values(&recorded),
        vec!["caller".to_string()],
        "the message RPC is skipped when the caller's map carries the key"
    );
}

/// A caller key that fails still leaves the message stashed: the message is
/// best-effort and independent of the caller-key outcome, which is what
/// propagates. The caller's map carries no entry under the message key here,
/// so the message is the value that lands.
#[tokio::test]
async fn a_failing_caller_key_does_not_skip_the_message_stash() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::FailKeys(vec!["label".into()], tonic::Code::Internal),
    );
    let err = backend
        .write(
            target(),
            b"hello".to_vec(),
            WriteOptions {
                user_metadata: Some(metadata_map(&[("label", "hero")])),
                message: Some("real".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("a lost caller key must surface");
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::Unknown);
    let values = message_stash_values(&recorded);
    assert_eq!(
        values,
        vec!["real".to_string()],
        "the message stash runs regardless of the caller key's outcome"
    );
}

/// `update_metadata` follows the same rule: a caller's `user_metadata_set`
/// entry under the message key stands and the message is not sent at all.
#[tokio::test]
async fn update_metadata_keeps_the_callers_entry_under_the_message_key() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let mut opts = UpdateMetadataOptions::default();
    opts.user_metadata_set
        .insert("x_ov_message".into(), "caller".into());
    opts.message = Some("real".into());
    backend
        .update_metadata(target(), opts, None)
        .await
        .expect("update_metadata ok");
    assert_eq!(message_stash_values(&recorded), vec!["caller"]);
}

/// Without a caller entry under the key, `update_metadata` stashes the message
/// after the caller's keys, replacing whatever the object held under it.
#[tokio::test]
async fn update_metadata_stashes_the_message_when_the_caller_sets_no_entry_under_its_key() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let mut opts = UpdateMetadataOptions::default();
    opts.user_metadata_set.insert("label".into(), "hero".into());
    opts.message = Some("real".into());
    backend
        .update_metadata(target(), opts, None)
        .await
        .expect("update_metadata ok");
    assert_eq!(message_stash_values(&recorded), vec!["real"]);
}

/// A write carrying no metadata at all is untouched by any of this.
#[tokio::test]
async fn a_write_without_user_metadata_is_unaffected_by_a_refusing_metadata_service() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    backend
        .write(target(), b"hello".to_vec(), WriteOptions::default(), None)
        .await
        .expect("a write with no metadata must not consult the metadata service");
    assert!(
        recorded.lock().unwrap().update_metadata_requests.is_empty(),
        "no metadata means no metadata RPC",
    );
}

// ---------------------------------------------------------------------------
// The host's own reserved-namespace keys are exempt from propagation.
//
// A broker or REST branch stamps `ovstorage_modified_by` on every mutating
// write, whether or not the caller asked for metadata. Failing the caller's
// committed write because the HOST's audit stamp did not land would charge the
// caller for a decision the host made — so a failure confined to the reserved
// namespace warns and returns Ok. The operator, who owns the audit trail, is
// who the warning is for, so these tests assert the warning EXISTS: a silent
// drop and a deliberate exemption are indistinguishable to a test that only
// checks the call succeeded.
// ---------------------------------------------------------------------------

/// Capture the tracing events emitted while an async `body` runs, each
/// rendered as ` | <field>=<value> …` so a field reads as a whole word between
/// separators.
///
/// Process-wide rather than thread-scoped: the warning is emitted from a
/// future the runtime is free to poll off the test's thread. The lock
/// serialises the capturing tests against each other; every other test in
/// this file is unaffected.
async fn captured_events<F, T>(body: F) -> (T, Vec<String>)
where
    F: std::future::Future<Output = T>,
{
    /// Async-aware: this guard is held across the body's await points, and a
    /// `std::sync::Mutex` held across an await can park a runtime worker
    /// holding the lock. `clippy::await_holding_lock` catches exactly that.
    static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    let guard = CAPTURE_LOCK.lock().await;
    let logs = ovstorage_test_log::ProcessLogs::start();
    let out = body.await;
    let events = logs
        .events()
        .iter()
        .map(|event| {
            event
                .fields()
                .iter()
                .map(|(name, value)| format!(" | {name}={value}"))
                .collect()
        })
        .collect();
    drop(logs);
    drop(guard);
    (out, events)
}

fn attribution_only_metadata() -> ovstorage_plugin::UserMetadata {
    metadata_map(&[(
        ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY,
        "alice@example",
    )])
}

/// A write carrying ONLY the host's attribution stamp still succeeds when the
/// stash fails — and the operator gets the warning, with the attribution flag
/// set so the one key they care about is not masked.
#[tokio::test]
async fn an_attribution_only_stash_failure_warns_but_does_not_fail_the_write() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    // The fixture must actually be reserved-only, or this test asserts nothing.
    let planted = attribution_only_metadata();
    assert!(
        planted
            .keys()
            .all(|k| k.starts_with(ovstorage_plugin::RESERVED_METADATA_PREFIX)),
        "fixture must contain only reserved keys: {planted:?}",
    );

    let opts = WriteOptions {
        user_metadata: Some(planted),
        ..Default::default()
    };
    let (result, events) =
        captured_events(backend.write(target(), b"hello".to_vec(), opts, None)).await;
    result.expect("the host's own stamp must not fail the caller's committed write");

    // The attempt really was made — otherwise this would pass for a build that
    // never stashes at all.
    assert!(
        recorded
            .lock()
            .unwrap()
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY),
        "the attribution stash must have been attempted",
    );

    // The operator's copy of the failure. Without this assertion a silent drop
    // and a deliberate exemption look identical.
    // Control the instrument before trusting a reading from it: a subscriber
    // that captured nothing at all is indistinguishable from a warning that was
    // never emitted, and only one of those is a product defect.
    assert!(
        !events.is_empty(),
        "the capture saw no events at all, so it proves nothing about the warning",
    );
    // The buffer is process-global, so a test running in parallel can drop its
    // own stash warning into it, hence a conjunction rather than the first
    // stash warning found. (Taking the first made this test fail under a
    // mutation of a call site it does not exercise — a false reading from
    // contamination, not a defect.)
    //
    // The fields whose value could be a PREFIX of another value are matched
    // with their surrounding delimiters: `keys_failed=1` would otherwise match
    // `keys_failed=10`, and the sample key would match any key that begins with
    // the attribution key. The two booleans are matched bare, which is
    // unambiguous because `=true` cannot prefix another value.
    events
        .iter()
        .find(|e| {
            e.contains("metadata stash after commit failed")
                && e.contains("attribution_failed=true")
                && e.contains("exempted=true")
                && e.contains(" | metadata.keys_failed=1 |")
                && e.contains(" | metadata.keys_total=1 |")
                && e.contains(&format!(
                    " | metadata.sample_failed_key={} |",
                    ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY
                ))
        })
        .unwrap_or_else(|| {
            panic!(
                "no stash warning naming a single failed attribution key was \
                 emitted; captured: {events:?}"
            )
        });
}

/// The control for the test above: with a CALLER key in the same map, the same
/// failure does propagate. Without this, "returns Ok" could equally mean the
/// propagation was broken outright.
#[tokio::test]
async fn a_caller_key_alongside_the_stamp_still_propagates() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let mut planted = attribution_only_metadata();
    planted.insert("label".into(), "hero".into());

    let opts = WriteOptions {
        user_metadata: Some(planted),
        ..Default::default()
    };
    let err = backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("a caller key that did not land must surface");
    assert_metadata_partial_completion(&err, ovstorage_plugin::StageOutcome::Unknown);

    // The counts describe the CALLER's map, not the host-augmented one: a
    // "1 of 2" here would name a map the caller never sent.
    let message = err.message();
    assert!(
        message.contains("1 of 1"),
        "counts must cover caller keys only, got {message:?}",
    );
}

/// The good path for the exemption: a write carrying only the stamp, against a
/// working metadata service, succeeds AND stores the stamp. The exemption must
/// not become a silent skip of the attribution write.
#[tokio::test]
async fn an_attribution_only_write_still_stores_the_stamp_when_the_service_works() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let opts = WriteOptions {
        user_metadata: Some(attribution_only_metadata()),
        ..Default::default()
    };
    backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect("write ok");

    let stored = recorded.lock().unwrap();
    assert!(
        stored
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY),
        "the stamp must still be written on the happy path",
    );
}

/// The stated consequence of testing the namespace rather than the one key the
/// host plants: a caller that sets its own `ovstorage_`-prefixed key on a path
/// with no attribution layer to strip it gets best-effort semantics.
///
/// Pinned deliberately. It is a real hole and an accepted one — the namespace is
/// documented as reserved for host-attested keys — but an accepted consequence
/// that no test names is indistinguishable from one nobody noticed, and the next
/// reader deserves to find it asserted rather than argued.
#[tokio::test]
async fn a_caller_key_inside_the_reserved_namespace_is_treated_as_the_hosts() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    // Not the attribution key: a key a caller invented inside the namespace.
    let smuggled = metadata_map(&[("ovstorage_my_own_key", "value")]);
    assert!(
        !smuggled.contains_key(ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY),
        "the fixture must not be the host's own stamp, or it proves nothing",
    );

    let opts = WriteOptions {
        user_metadata: Some(smuggled),
        ..Default::default()
    };
    backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect("a reserved-namespace key is treated as the host's, so Ok");

    // "Treated as the host's" means ATTEMPTED and then exempted. Without this
    // the test would pass for a build that skipped reserved keys entirely,
    // which is a different behaviour with the same return value.
    assert!(
        recorded
            .lock()
            .unwrap()
            .update_metadata_requests
            .iter()
            .any(|r| r.user_metadata_key == "ovstorage_my_own_key"),
        "the reserved key must have been attempted, not skipped",
    );

    // Control: the identical write with a NON-reserved key does surface, so
    // this test is about the namespace and not about propagation being broken.
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let opts = WriteOptions {
        user_metadata: Some(metadata_map(&[("my-own-key", "value")])),
        ..Default::default()
    };
    backend
        .write(target(), b"hello".to_vec(), opts, None)
        .await
        .expect_err("the same key outside the namespace must surface");
}

/// The caller's error must quote a CALLER key's failure, never the host
/// stamp's.
///
/// `map` is a `HashMap`, so iteration order is unspecified. A single failure
/// sample shared between the operator warning and the caller's error lets the
/// stamp's message become the caller's `reason` whenever the stamp is visited
/// first — nondeterministically, on identical input, and pairing a situation
/// computed from caller keys with a message from a key the caller never sent.
///
/// Both keys fail here with distinguishable messages, so the assertion is about
/// which one was selected rather than about whether anything failed. Looped
/// because the defect is order-dependent: one pass could pick the right sample
/// by luck.
#[tokio::test]
async fn the_callers_error_never_quotes_the_host_stamps_failure() {
    for attempt in 0..16 {
        let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
        set_update_behavior(
            &recorded,
            UpdateMetadataBehavior::FailKeys(
                vec![
                    "label".into(),
                    ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY.into(),
                ],
                tonic::Code::Internal,
            ),
        );
        let mut planted = attribution_only_metadata();
        planted.insert("label".into(), "hero".into());

        let opts = WriteOptions {
            user_metadata: Some(planted),
            ..Default::default()
        };
        let err = backend
            .write(target(), b"hello".to_vec(), opts, None)
            .await
            .expect_err("a failed caller key must surface");

        let message = err.message();
        assert!(
            message.contains("fake refused key label"),
            "attempt {attempt}: the caller's error must quote the caller's key, \
             got {message:?}",
        );
        assert!(
            !message.contains(ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY),
            "attempt {attempt}: the caller's error quoted the host stamp's \
             failure, got {message:?}",
        );
    }
}

/// `service_unreachable` distinguishes "no RPC was ever dispatched" from "keys
/// were individually refused". It replaced an empty `sample_failed_key` as the
/// signal, because nothing rejects an empty metadata key from a caller, so
/// emptiness was a sentinel a caller could forge.
///
/// Only the per-key path is reachable from a test — the client-unavailable
/// producer needs `metadata_client()` to fail, and the transport memoises one
/// channel per kind and never evicts it, so after a successful write that call
/// cannot fail. That asymmetry is the point of the assertion: the field must
/// read `false` on the path that IS reachable, or the flag would be worse than
/// the sentinel it replaced.
#[tokio::test]
async fn a_per_key_refusal_is_not_reported_as_an_unreachable_service() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    set_update_behavior(
        &recorded,
        UpdateMetadataBehavior::AlwaysFail(tonic::Code::Internal),
    );
    let opts = WriteOptions {
        user_metadata: Some(attribution_only_metadata()),
        ..Default::default()
    };
    let (result, events) =
        captured_events(backend.write(target(), b"hello".to_vec(), opts, None)).await;
    result.expect("a reserved-only failure returns Ok");

    assert!(
        !events.is_empty(),
        "the capture saw no events at all, so it proves nothing",
    );
    let warning = events
        .iter()
        .find(|e| {
            e.contains("metadata stash after commit failed")
                && e.contains(&format!(
                    " | metadata.sample_failed_key={} |",
                    ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY
                ))
        })
        .unwrap_or_else(|| panic!("no stash warning emitted; captured: {events:?}"));

    assert!(
        warning.contains("service_unreachable=false"),
        "a key that was individually refused must not read as an unreachable \
         service: {warning}",
    );
    // Control on the instrument: the field is present at all, so the assertion
    // above is about its value and not about a field name that never renders.
    assert!(
        warning.contains("service_unreachable="),
        "the field must be emitted: {warning}",
    );
}

/// Drain `list_versions` for `target()`, surfacing an open-time refusal and a
/// first-entry refusal the same way.
async fn collect_versions(
    backend: &OmniverseStorageBackend,
) -> ovstorage_plugin::Result<Vec<ovstorage_plugin::ObjectInfo>> {
    let stream = backend
        .list_versions(target(), ListVersionsOptions::default(), None)
        .await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}

#[tokio::test]
async fn post_commit_annotations_target_the_committed_identity_at_every_commit_site() {
    // 1. Inline write: user_metadata (including `acl` and host attribution) + message.
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    backend
        .write(
            target(),
            b"hello".to_vec(),
            WriteOptions {
                user_metadata: Some(metadata_map(&[
                    ("label", "hero"),
                    ("acl", "read"),
                    (
                        ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY,
                        "alice@example",
                    ),
                ])),
                message: Some("inline-msg".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("inline write ok");
    {
        let stored = recorded.lock().unwrap();
        assert_eq!(stored.update_metadata_requests.len(), 4);
        for req in &stored.update_metadata_requests {
            assert_eq!(
                req.uri, "etag-inline",
                "inline write must send every post-commit annotation to the committed identity, got {:?}",
                req,
            );
        }
    }

    // 2. Single-redirect completion: user_metadata + message.
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                user_metadata: Some(metadata_map(&[("label", "hero")])),
                message: Some("redirect-msg".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: vec![RedirectResult {
            status_code: 200,
            captured_headers: vec![("etag".into(), "remote-etag".into())],
            captured_body: Vec::new(),
        }],
    };
    backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect("single-redirect continue_write ok");
    {
        let stored = recorded.lock().unwrap();
        assert_eq!(stored.update_metadata_requests.len(), 2);
        for req in &stored.update_metadata_requests {
            assert_eq!(
                req.uri, "etag-after-redirect",
                "single-redirect completion must send annotations to the committed identity, got {:?}",
                req,
            );
        }
    }

    // 3. Multipart completion: user_metadata + message.
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
    let batch = backend
        .write_redirect(
            target(),
            WriteOptions {
                size_hint: Some(1024),
                user_metadata: Some(metadata_map(&[("label", "hero")])),
                message: Some("multipart-msg".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("write_redirect ok");
    let results = RedirectResultBatch {
        results: batch
            .redirects
            .iter()
            .enumerate()
            .map(|(idx, _)| RedirectResult {
                status_code: 200,
                captured_headers: vec![("etag".into(), format!("part-{idx}"))],
                captured_body: Vec::new(),
            })
            .collect(),
    };
    backend
        .continue_write(target(), batch, results, None, None)
        .await
        .expect("multipart continue_write ok");
    {
        let stored = recorded.lock().unwrap();
        assert_eq!(stored.update_metadata_requests.len(), 2);
        for req in &stored.update_metadata_requests {
            assert_eq!(
                req.uri, "etag-after-multipart",
                "multipart completion must send annotations to the committed identity, got {:?}",
                req,
            );
        }
    }

    // 4. Copy: message.
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let dest = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/copied").unwrap(),
    };
    backend
        .copy(
            target(),
            dest.clone(),
            CopyOptions {
                message: Some("copy-msg".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("copy ok");
    {
        let stored = recorded.lock().unwrap();
        assert_eq!(stored.update_metadata_requests.len(), 1);
        assert_eq!(stored.update_metadata_requests[0].uri, "copy-result-etag");
        assert_eq!(
            stored.update_metadata_requests[0].user_metadata_key,
            "x_ov_message"
        );
    }

    // 5. Rename (Move): message.
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let moved_dest = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/moved").unwrap(),
    };
    backend
        .rename(
            target(),
            moved_dest,
            RenameOptions {
                message: Some("move-msg".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("rename ok");
    {
        let stored = recorded.lock().unwrap();
        assert_eq!(stored.update_metadata_requests.len(), 1);
        assert_eq!(stored.update_metadata_requests[0].uri, "move-result-etag");
        assert_eq!(
            stored.update_metadata_requests[0].user_metadata_key,
            "x_ov_message"
        );
    }
}

#[tokio::test]
async fn missing_or_empty_identity_degrades_consistently_across_stat_list_and_post_commit() {
    for identity_behavior in [IdentityBehavior::Missing, IdentityBehavior::Empty] {
        // 1. stat requesting all fields succeeds and reads at the resource address.
        let (backend, recorded) = spawn_fake_server_full(
            WriteServerBehavior::Inline,
            ReadServerBehavior::Empty,
            AclResponse::OtherKey,
        )
        .await;
        recorded.lock().unwrap().stat_identity_behavior = identity_behavior;
        let info = backend
            .stat(
                target(),
                StatOptions {
                    fields: InfoFields::all(),
                    versioned_address: false,
                },
                None,
            )
            .await
            .expect("stat with missing/empty identity must succeed");
        assert_eq!(info.etag, None, "{identity_behavior:?}");
        assert_eq!(
            info.etag_strength,
            EtagStrength::Unspecified,
            "{identity_behavior:?}"
        );
        assert_eq!(
            info.user_metadata
                .as_ref()
                .and_then(|m| m.get("label"))
                .map(String::as_str),
            Some("widget"),
            "{identity_behavior:?}"
        );
        assert_eq!(
            metadata_uris(&recorded),
            [target().resolved_address.as_str()],
            "{identity_behavior:?}: only the address is read"
        );

        // 2. list and list_stream requesting all fields keep entries with missing/empty identity.
        let frame_without_identity = || ff::ListStatResponse {
            subfolder_addresses: Vec::new(),
            entries: vec![ff::ListItem {
                resource_address: "omni://server/path/a.usd".into(),
                resource_info: Some(fo::ResourceInfo {
                    resource_identity: identity_behavior.into_resource_identity("unused"),
                    metadata: Some(fo::Metadata {
                        data_object_size: Some(7),
                        last_modified_timestamp: None,
                    }),
                }),
            }],
        };

        let (frame_tx, frame_rx) = mpsc::channel(1);
        frame_tx
            .send(Ok(frame_without_identity()))
            .await
            .expect("send listing response");
        drop(frame_tx);
        let (backend, recorded) = spawn_fake_server_full_with_versions_capabilities_and_list(
            WriteServerBehavior::Inline,
            ReadServerBehavior::Empty,
            AclResponse::OtherKey,
            VersionServerBehavior::default(),
            CapabilityServerBehavior::default(),
            capabilities(),
            Some(frame_rx),
        )
        .await;
        let page = backend
            .list(
                target(),
                ListOptions {
                    fields: InfoFields::all(),
                    ..ListOptions::default()
                },
                None,
            )
            .await
            .expect("list with missing/empty identity must succeed");
        assert_eq!(page.len(), 1, "{identity_behavior:?}");
        assert_eq!(page[0].etag, None, "{identity_behavior:?}");
        assert_eq!(
            page[0].etag_strength,
            EtagStrength::Unspecified,
            "{identity_behavior:?}"
        );
        assert_eq!(
            metadata_uris(&recorded),
            ["omni://server/path/a.usd"],
            "{identity_behavior:?}: only the address is read"
        );

        let (frame_tx, frame_rx) = mpsc::channel(1);
        frame_tx
            .send(Ok(frame_without_identity()))
            .await
            .expect("send listing response");
        drop(frame_tx);
        let (backend, recorded) = spawn_fake_server_full_with_versions_capabilities_and_list(
            WriteServerBehavior::Inline,
            ReadServerBehavior::Empty,
            AclResponse::OtherKey,
            VersionServerBehavior::default(),
            CapabilityServerBehavior::default(),
            capabilities(),
            Some(frame_rx),
        )
        .await;
        let stream = backend
            .list_stream(
                target(),
                ListOptions {
                    fields: InfoFields::all(),
                    ..ListOptions::default()
                },
                None,
            )
            .await
            .expect("list_stream opens");
        let streamed = ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
            .await
            .expect("list_stream with missing/empty identity must succeed");
        assert_eq!(streamed.len(), 1, "{identity_behavior:?}");
        assert_eq!(streamed[0].etag, None, "{identity_behavior:?}");
        assert_eq!(
            streamed[0].etag_strength,
            EtagStrength::Unspecified,
            "{identity_behavior:?}"
        );
        assert_eq!(
            metadata_uris(&recorded),
            ["omni://server/path/a.usd"],
            "{identity_behavior:?}: only the address is read"
        );

        // 3. Inline write, single-redirect completion, multipart completion, copy, and rename
        //    all fall back to the destination resource address when the commit response carries
        //    no non-empty identity.
        let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
        recorded.lock().unwrap().commit_identity_behavior = identity_behavior;
        let write_res = backend
            .write(
                target(),
                b"hello".to_vec(),
                WriteOptions {
                    user_metadata: Some(metadata_map(&[("label", "hero")])),
                    message: Some("inline-msg".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("inline write without identity must succeed");
        assert_eq!(write_res.info.etag, None, "{identity_behavior:?}");
        assert_eq!(
            write_res.info.etag_strength,
            EtagStrength::Unspecified,
            "{identity_behavior:?}"
        );
        {
            let stored = recorded.lock().unwrap();
            assert_eq!(stored.update_metadata_requests.len(), 2);
            for req in &stored.update_metadata_requests {
                assert_eq!(
                    req.uri,
                    target().resolved_address.as_str(),
                    "{identity_behavior:?}: inline write must fall back to destination address",
                );
            }
        }

        let (backend, recorded) = spawn_fake_server(WriteServerBehavior::SingleRedirect).await;
        recorded.lock().unwrap().commit_identity_behavior = identity_behavior;
        let step = drive_single_redirect(&backend, Some(metadata_map(&[("label", "hero")])))
            .await
            .expect("single-redirect completion without identity must succeed");
        match step {
            WriteStep::Done(res) => {
                assert_eq!(res.info.etag, None, "{identity_behavior:?}");
                assert_eq!(
                    res.info.etag_strength,
                    EtagStrength::Unspecified,
                    "{identity_behavior:?}"
                );
            }
            other => panic!("expected Done, got {other:?}"),
        }
        assert_eq!(
            recorded.lock().unwrap().update_metadata_requests[0].uri,
            target().resolved_address.as_str(),
            "{identity_behavior:?}: single-redirect completion must fall back to destination address",
        );

        let (backend, recorded) =
            spawn_fake_server(WriteServerBehavior::Multipart { parts: 2 }).await;
        recorded.lock().unwrap().commit_identity_behavior = identity_behavior;
        let batch = backend
            .write_redirect(
                target(),
                WriteOptions {
                    size_hint: Some(1024),
                    user_metadata: Some(metadata_map(&[("label", "hero")])),
                    message: Some("mp-msg".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("write_redirect ok");
        let results = RedirectResultBatch {
            results: batch
                .redirects
                .iter()
                .enumerate()
                .map(|(idx, _)| RedirectResult {
                    status_code: 200,
                    captured_headers: vec![("etag".into(), format!("part-{idx}"))],
                    captured_body: Vec::new(),
                })
                .collect(),
        };
        let step = backend
            .continue_write(target(), batch, results, None, None)
            .await
            .expect("multipart completion without identity must succeed");
        match step {
            WriteStep::Done(res) => {
                assert_eq!(res.info.etag, None, "{identity_behavior:?}");
                assert_eq!(
                    res.info.etag_strength,
                    EtagStrength::Unspecified,
                    "{identity_behavior:?}"
                );
            }
            other => panic!("expected Done, got {other:?}"),
        }
        for req in &recorded.lock().unwrap().update_metadata_requests {
            assert_eq!(
                req.uri,
                target().resolved_address.as_str(),
                "{identity_behavior:?}: multipart completion must fall back to destination address",
            );
        }

        let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
        recorded.lock().unwrap().commit_identity_behavior = identity_behavior;
        let dest = ResolvedTarget {
            backend_id: BackendId("test".into()),
            resolved_address: Url::parse("omni://server/copied").unwrap(),
        };
        let copy_step = backend
            .copy(
                target(),
                dest.clone(),
                CopyOptions {
                    message: Some("copy-msg".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("copy without commit identity must succeed");
        match copy_step {
            WriteStep::Done(res) => {
                assert_eq!(res.info.etag, None, "{identity_behavior:?}");
                assert_eq!(
                    res.info.etag_strength,
                    EtagStrength::Unspecified,
                    "{identity_behavior:?}"
                );
            }
            other => panic!("expected Done, got {other:?}"),
        }
        assert_eq!(
            recorded.lock().unwrap().update_metadata_requests[0].uri,
            dest.resolved_address.as_str(),
            "{identity_behavior:?}: copy must fall back to destination address",
        );

        let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
        recorded.lock().unwrap().commit_identity_behavior = identity_behavior;
        let moved = ResolvedTarget {
            backend_id: BackendId("test".into()),
            resolved_address: Url::parse("omni://server/moved").unwrap(),
        };
        backend
            .rename(
                target(),
                moved.clone(),
                RenameOptions {
                    message: Some("move-msg".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("rename without commit identity must succeed");
        assert_eq!(
            recorded.lock().unwrap().update_metadata_requests[0].uri,
            moved.resolved_address.as_str(),
            "{identity_behavior:?}: rename must fall back to destination address (never empty)",
        );
    }
}

#[tokio::test]
async fn update_metadata_forwards_the_callers_address_verbatim_including_version_selectors() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    let pinned = ResolvedTarget {
        backend_id: BackendId("test".into()),
        resolved_address: Url::parse("omni://server/path?version=v1").unwrap(),
    };
    let mut opts = UpdateMetadataOptions {
        message: Some("annotated-version".into()),
        ..Default::default()
    };
    opts.user_metadata_set.insert("label".into(), "hero".into());
    opts.user_metadata_remove.push("obsolete".into());

    let info = backend
        .update_metadata(pinned.clone(), opts, None)
        .await
        .expect("update_metadata must forward a version-selected address to the service");
    assert_eq!(
        info.etag.as_deref(),
        Some("identity:omni://server/path?version=v1")
    );

    let stored = recorded.lock().unwrap();
    assert_eq!(stored.update_metadata_requests.len(), 2);
    for req in &stored.update_metadata_requests {
        assert_eq!(req.uri, pinned.resolved_address.as_str());
    }
    assert_eq!(stored.delete_metadata_requests.len(), 1);
    assert_eq!(
        stored.delete_metadata_requests[0].uri,
        pinned.resolved_address.as_str()
    );
    assert_eq!(stored.get_metadata_requests.len(), 1);
    assert_eq!(
        stored.get_metadata_requests[0].uri,
        pinned.resolved_address.as_str()
    );
}

fn metadata_uris(recorded: &Arc<Mutex<Recorded>>) -> Vec<String> {
    let mut uris: Vec<String> = recorded
        .lock()
        .unwrap()
        .get_metadata_requests
        .iter()
        .map(|request| request.uri.clone())
        .collect();
    uris.sort();
    uris
}

fn seed_address_and_identity_metadata(
    recorded: &Arc<Mutex<Recorded>>,
    address: &str,
    identity: &str,
) {
    let keys = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect::<Vec<_>>()
    };
    recorded.lock().unwrap().metadata_by_uri = vec![
        (
            address.to_string(),
            keys(&[
                ("origin", "versionless"),
                ("label", "versionless"),
                ("modified_by", "address@example"),
            ]),
        ),
        (
            identity.to_string(),
            keys(&[("label", "per-version"), ("modified_by", "version@example")]),
        ),
    ];
}

fn assert_layered_metadata(info: &ObjectInfo) {
    let user = info.user_metadata.as_ref().expect("user metadata merged");
    assert_eq!(
        user.get("label").map(String::as_str),
        Some("per-version"),
        "{}: the identity's key wins on a duplicate",
        info.address
    );
    assert_eq!(
        user.get("origin").map(String::as_str),
        Some("versionless"),
        "{}: a key only at the address is kept",
        info.address
    );
    assert_eq!(
        info.modified_by.as_deref(),
        Some("version@example"),
        "{}: modified_by follows the identity",
        info.address
    );
    let sys = info
        .system_metadata
        .as_ref()
        .expect("system metadata merged");
    assert_eq!(
        sys.get("modified_by").map(String::as_str),
        Some("version@example")
    );
}

/// Stat requesting all fields reads the caller's address and the identity Stat
/// returned, and layers the identity's keys over the address's.
#[tokio::test]
async fn stat_standard_metadata_layers_identity_metadata_over_address_metadata() {
    let (backend, recorded) = spawn_fake_server(WriteServerBehavior::Inline).await;
    seed_address_and_identity_metadata(
        &recorded,
        "omni://server/path",
        "identity:omni://server/path",
    );
    let info = backend
        .stat(
            target(),
            StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            },
            None,
        )
        .await
        .expect("stat ok");
    assert_layered_metadata(&info);
    assert_eq!(
        metadata_uris(&recorded),
        ["identity:omni://server/path", "omni://server/path"]
    );
}

/// `list` and `list_stream` read each file entry's address and identity and
/// layer them the same way stat does.
#[tokio::test]
async fn list_standard_metadata_layers_identity_metadata_over_address_metadata() {
    for streamed in [false, true] {
        let (frame_tx, frame_rx) = mpsc::channel(1);
        frame_tx
            .send(Ok(listing_frame()))
            .await
            .expect("send listing response");
        drop(frame_tx);
        let (backend, recorded) = spawn_fake_server_with_list(frame_rx).await;
        let mut seeded = Vec::new();
        for name in ["a", "b"] {
            seed_address_and_identity_metadata(
                &recorded,
                &format!("omni://server/path/{name}.usd"),
                &format!("{name}-etag"),
            );
            seeded.append(&mut recorded.lock().unwrap().metadata_by_uri);
        }
        recorded.lock().unwrap().metadata_by_uri = seeded;
        let opts = ListOptions {
            fields: InfoFields::all(),
            ..ListOptions::default()
        };
        let items = if streamed {
            let stream = backend
                .list_stream(target(), opts, None)
                .await
                .expect("list stream opens");
            ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
                .await
                .expect("list stream ok")
        } else {
            backend.list(target(), opts, None).await.expect("list ok")
        };
        assert_eq!(items.len(), 3, "streamed={streamed}");
        assert!(items[0].user_metadata.is_none(), "subfolder reads nothing");
        for item in &items[1..] {
            assert_layered_metadata(item);
        }
        assert_eq!(
            metadata_uris(&recorded),
            [
                "a-etag",
                "b-etag",
                "omni://server/path/a.usd",
                "omni://server/path/b.usd"
            ],
            "streamed={streamed}"
        );
    }
}
