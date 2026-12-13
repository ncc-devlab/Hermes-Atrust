//! aTrust authentication control-plane state and requests.

mod auth_config;
mod cas;
mod client;
mod index;
mod material;
mod node_select;
mod password;
mod profile;
mod resource;
mod resource_cache;
mod routing;
mod session;
mod store;

pub use auth_config::{AuthConfigOptions, AuthConfiguration, AuthInfo, LoginState};
pub use cas::{CasCallbackCredential, CasChallenge, CasError, CasExchange, parse_portal_ticket};
pub use client::{
    AuthClient, AuthError, PASSPORT_TOKEN_LIFETIME_MS, PassportTokenExchange,
    PassportTokenOnlineOutcome, SESSION_INVALID_CODE, SESSION_TIMEOUT_CODE,
};
pub use material::{
    MaterialError, SessionMaterial, SessionMaterialLog, SidCookieSource, extract_sid_from_cookies,
    generate_provisional_sign_key,
};
pub use node_select::{
    NodeMeasurement, NodeSelectError, NodeSelection, SelectionSource, UnadvertisedNode,
    select_node, select_node_with,
};
pub use password::{PasswordAuthOutcome, PasswordCredentials, PasswordError};
pub use profile::AuthProtocolProfile;
pub use resource::{
    ClientResources, DEFAULT_NODE_PORT, DnsServers, DomainResource, IpResource, NodeAddress,
    NodeGroup, ResolvedNodeEndpoint, ResolvedNodeGroup, ResourceError, ResourceProtocol,
};
pub use resource_cache::{ResourceCache, ResourceRefreshTask, ResourceSnapshot};
pub use routing::{Destination, DomainFlow, FlowKey, FlowProtocol, MatchedResource, ResourceIndex};
pub use session::{AuthStep, SessionProgress};
pub use store::{
    LoginMethod, SESSION_STORE_VERSION, SessionStoreError, StoredCookie, StoredSession,
};
