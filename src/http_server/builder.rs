use std::sync::Arc;

use my_http_server::controllers::ControllersMiddleware;

pub fn build_controllers() -> ControllersMiddleware {
    let mut result = ControllersMiddleware::new(None, None);

    //result.register_get_action(Arc::new(
    //    super::controllers::configuration::TestConfigurationAction::new(app.clone()),
    //));

    //result.register_get_action(Arc::new(
    //    super::controllers::configuration::TestAndApplyAction::new(app.clone()),
    //));

    result.register_get_action(Arc::new(
        super::controllers::initialize::IsInitializedAction,
    ));

    result.register_post_action(Arc::new(super::controllers::initialize::InitializeAction));

    result.register_post_action(Arc::new(
        super::controllers::private_keys::SetPrivateKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::private_keys::DeletePrivateKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::private_keys::ListPrivateKeysAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::private_keys::GeneratePrivateKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::private_keys::DownloadPrivateKeyAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::network_keys::SetNetworkKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::network_keys::GenerateNetworkKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::network_keys::DownloadNetworkKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::network_keys::DeleteNetworkKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::network_keys::ListNetworkKeysAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::gateway_connections::SetGatewayConnectionAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::gateway_connections::DeleteGatewayConnectionAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::gateway_connections::ListGatewayConnectionsAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::google_auth::SetGoogleAuthAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::google_auth::DeleteGoogleAuthAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::google_auth::ListGoogleAuthsAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::gateway_authorized_keys::SetGatewayAuthorizedKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::gateway_authorized_keys::DeleteGatewayAuthorizedKeyAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::gateway_authorized_keys::ListGatewayAuthorizedKeysAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::gateway_server::SetGatewayServerAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::gateway_server::DeleteGatewayServerAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::gateway_server::GetGatewayServerAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::secure_settings::GetSecureSettingsAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::secure_settings::SetSecureSettingsAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::mcp_admin_mode::SetMcpAdminModeAction,
    ));
    result.register_post_action(Arc::new(
        super::controllers::mcp_admin_mode::GetMcpAdminModeAction,
    ));

    result.register_get_action(Arc::new(
        super::controllers::configuration::GetCurrentConfigAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::configuration::ReloadEndpointAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::configuration::ReloadPortAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::configuration::ReloadUnixHostAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::configuration::RefreshSslCertificateAction,
    ));

    result.register_post_action(Arc::new(super::controllers::configuration::RefreshCaAction));

    result.register_post_action(Arc::new(
        super::controllers::configuration::RefreshUsersListAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::configuration::RefreshIpListAction,
    ));

    result.register_get_action(Arc::new(super::controllers::logs::GetPortLogsAction));
    result.register_get_action(Arc::new(super::controllers::logs::GetEndpointLogsAction));
    result.register_get_action(Arc::new(super::controllers::logs::GetLocationLogsAction));
    result.register_post_action(Arc::new(super::controllers::logs::SetEndpointDebugAction));
    result.register_post_action(Arc::new(super::controllers::logs::SetLocationDebugAction));

    result.register_get_action(Arc::new(super::controllers::prometheus::GetMetricsAction));

    result.register_get_action(Arc::new(
        super::controllers::ip_blocklist::CheckIpBlocklistAction,
    ));

    result.register_post_action(Arc::new(super::controllers::ip_blocklist::UnblockIpAction));

    result.register_get_action(Arc::new(
        super::controllers::ssl_certificates::GetCurrentSslCertificatesAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::ssl_certificates::InitSslCertificateAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::ssl_certificates::InitSslCertificateFromPemAction,
    ));

    result.register_get_action(Arc::new(
        super::controllers::ssl_certificates::GetSslCertificateAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::client_certificates::InitClientCertificateCaAction,
    ));

    result.register_post_action(Arc::new(
        super::controllers::client_certificates::InitClientCertificateCaFromPemAction,
    ));

    result.register_get_action(Arc::new(
        super::controllers::client_certificates::GetClientCertificateCaAction,
    ));

    result.register_delete_action(Arc::new(
        super::controllers::client_certificates::DeleteClientCertificateCaAction,
    ));

    result.register_post_action(Arc::new(super::controllers::ssh::InitPassKeyAction));

    result.register_get_action(Arc::new(
        super::controllers::debug::GetUpstreamsSnapshotAction,
    ));

    result
}
