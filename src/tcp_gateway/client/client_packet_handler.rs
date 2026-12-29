use std::sync::Arc;

use crate::tcp_gateway::{
    ConnectionEnd, TcpGatewayConnection, TcpGatewayContract, TcpGatewayInner,
    TcpGatewayPacketHandler,
};

pub struct TcpGatewayClientPacketHandler {
    debug: bool,
}

impl TcpGatewayClientPacketHandler {
    pub fn new(debug: bool) -> Self {
        Self { debug }
    }

    async fn handle_client_packet<'d>(
        &self,
        contract: TcpGatewayContract<'d>,
        tcp_gateway: &Arc<TcpGatewayInner>,
        gateway_connection: &Arc<TcpGatewayConnection>,
    ) {
        match contract {
            TcpGatewayContract::Connect {
                connection_id,
                timeout,
                remote_host,
                receive_window,
            } => {
                if !gateway_connection.is_incoming_forward_connection_allowed() {
                    crate::tcp_gateway::scripts::send_connection_error(
                        gateway_connection.as_ref(),
                        connection_id,
                        "Forward connections are disabled this way to gateway",
                        true,
                        false,
                    );
                    return;
                }

                let remote_host = remote_host.to_string();
                let gateway_connection = gateway_connection.clone();
                crate::app::spawn_named(
                    "tcp_gateway_client_forward_connect",
                    crate::tcp_gateway::scripts::handle_forward_connect(
                        connection_id,
                        remote_host,
                        timeout,
                        receive_window,
                        gateway_connection,
                    ),
                );
            }
            TcpGatewayContract::Connected { connection_id } => {
                if self.debug {
                    println!("Got Gateway payload connected: {}", connection_id);
                }

                gateway_connection.notify_forward_proxy_connection_accepted(connection_id);
            }
            TcpGatewayContract::ConnectionError {
                connection_id,
                error,
            } => {
                println!(
                    "Gateway: [{}]. Connection error with id {}. Message: {}",
                    gateway_connection.get_gateway_id(),
                    connection_id,
                    error
                );

                // A connect the peer refused, or a connection it does not know: a reset, whatever
                // the text says.
                gateway_connection
                    .end_tunnelled_connection(connection_id, ConnectionEnd::Reset(error));
            }
            TcpGatewayContract::Fin { connection_id } => {
                gateway_connection.end_tunnelled_connection(connection_id, ConnectionEnd::Closed);
            }
            TcpGatewayContract::Rst {
                connection_id,
                reason,
            } => {
                println!(
                    "Gateway: [{}]. Connection with id {} is reset. Reason: {}",
                    gateway_connection.get_gateway_id(),
                    connection_id,
                    reason
                );

                gateway_connection
                    .end_tunnelled_connection(connection_id, ConnectionEnd::Reset(reason));
            }
            TcpGatewayContract::ForwardPayload {
                connection_id,

                payload,
            } => crate::tcp_gateway::scripts::forward_payload(
                gateway_connection,
                connection_id,
                payload.as_slice(),
            ),

            TcpGatewayContract::BackwardPayload {
                connection_id,
                payload,
            } => {
                gateway_connection
                    .incoming_payload_for_proxy_connection(connection_id, payload.as_slice());
            }
            TcpGatewayContract::WindowUpdate {
                connection_id,
                credit,
            } => gateway_connection.incoming_window_update(connection_id, credit),
            TcpGatewayContract::Ping => {
                // The server does not ping.
            }
            TcpGatewayContract::Pong => {
                gateway_connection.ping_stop_watch.pause();
                let duration = gateway_connection
                    .ping_stop_watch
                    .duration()
                    .as_positive_or_zero();

                gateway_connection.last_ping_duration.update(duration);
                let update_ping_time = TcpGatewayContract::UpdatePingTime { duration };
                gateway_connection.send_payload(&update_ping_time);
            }
            TcpGatewayContract::GetFileRequest { path, request_id } => {
                crate::tcp_gateway::scripts::serve_file(
                    request_id,
                    path.to_string(),
                    gateway_connection.clone(),
                )
                .await
            }

            TcpGatewayContract::GetFileResponse {
                request_id,
                status,
                content,
            } => {
                gateway_connection
                    .notify_file_response(request_id, status, content)
                    .await;
            }

            TcpGatewayContract::UpdatePingTime { duration: _ } => {}

            TcpGatewayContract::SyncSslCertificatesRequest { .. } => {
                // Clients do not serve cert sync requests.
            }

            TcpGatewayContract::SyncSslCertificateNotFound { cert_id } => {
                if !is_synced(tcp_gateway, gateway_connection, cert_id) {
                    return;
                }

                let cert_id = cert_id.to_string();
                let gw_id = gateway_connection.get_gateway_id();

                let existing = crate::app::APP_CTX
                    .ssl_certificates_cache
                    .read(|c| {
                        c.ssl_certs
                            .get(crate::configurations::SslCertificateIdRef::new(
                                cert_id.as_str(),
                            ))
                    })
                    .await;

                let Some(holder) = existing else {
                    return;
                };

                if !matches!(
                    holder.origin,
                    crate::ssl::SslCertificateOrigin::GatewayPushed { .. }
                ) {
                    return;
                }

                crate::app::APP_CTX
                    .ssl_certificates_cache
                    .write(|c| {
                        c.ssl_certs
                            .remove(crate::configurations::SslCertificateIdRef::new(
                                cert_id.as_str(),
                            ));
                    })
                    .await;

                println!(
                    "removed ssl_certificate '{}' — not present on gateway [{}]",
                    cert_id, gw_id
                );
            }

            TcpGatewayContract::SyncSslCertificates {
                cert_id,
                cert_pem,
                private_key_pem,
            } => {
                if !is_synced(tcp_gateway, gateway_connection, cert_id) {
                    return;
                }

                let cert_id = cert_id.to_string();
                let gw_id = gateway_connection.get_gateway_id();
                let cert_vec: Vec<u8> = cert_pem.as_slice().to_vec();
                let pk_vec: Vec<u8> = private_key_pem.as_slice().to_vec();

                match crate::ssl::SslCertificate::new(pk_vec.clone(), cert_vec.clone()) {
                    Ok(ssl_cert) => {
                        let gw_id_owned = gw_id.to_string();
                        crate::app::APP_CTX
                            .ssl_certificates_cache
                            .write(|config| {
                                let id_ref = crate::configurations::SslCertificateIdRef::new(
                                    cert_id.as_str(),
                                );
                                config.ssl_certs.add_or_update(
                                    id_ref,
                                    ssl_cert,
                                    crate::ssl::SslCertificateOrigin::GatewayPushed {
                                        gateway_id: gw_id_owned,
                                    },
                                    cert_vec,
                                    pk_vec,
                                );
                            })
                            .await;
                        println!(
                            "received ssl_certificate '{}' from gateway [{}]",
                            cert_id, gw_id
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "Gateway client: failed to parse pushed SSL cert '{}' from [{}]: {}",
                            cert_id, gw_id, err
                        );
                    }
                }
            }
        }
    }
}

/// Whether the certificate `cert_id` is one this client syncs. The endpoints of this proxy take
/// their certificates by the id: what the server says of any other one - of its own ones, say - is
/// not for the server to change.
fn is_synced(
    tcp_gateway: &TcpGatewayInner,
    gateway_connection: &TcpGatewayConnection,
    cert_id: &str,
) -> bool {
    let is_synced = tcp_gateway
        .sync_ssl_certificates
        .iter()
        .any(|id| id == cert_id);

    if !is_synced {
        eprintln!(
            "Gateway client: [{}] sent ssl_certificate {cert_id:?}, which is not in sync_ssl_certificates of this client - it is not taken",
            gateway_connection.get_gateway_id()
        );
    }

    is_synced
}

#[async_trait::async_trait]
impl TcpGatewayPacketHandler for TcpGatewayClientPacketHandler {
    async fn handle_packet<'d>(
        &self,
        contract: TcpGatewayContract<'d>,
        tcp_gateway: &Arc<TcpGatewayInner>,
        gateway_connection: &Arc<TcpGatewayConnection>,
    ) -> Result<(), String> {
        self.handle_client_packet(contract, tcp_gateway, gateway_connection)
            .await;

        Ok(())
    }
}
