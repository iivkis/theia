//! Product composition of the independent carrier pool with verified route evidence.
use crate::{descriptor::Rotation, network_scope::Scope};
pub(crate) use theia_client::connection_pool::profile_budget;
use theia_transport::transport_policy::RotationBounds;

pub(crate) type Pool<C> = theia_client::connection_pool::Pool<C, Scope>;
pub(crate) type Lease<C> = theia_client::connection_pool::Lease<C, Scope>;

pub(crate) fn with_rotation<C: Send + Sync + 'static>(rotation: &Rotation) -> Pool<C> {
    Pool::with_rotation(RotationBounds {
        lifetime_min_s: rotation.lifetime_min_s,
        lifetime_max_s: rotation.lifetime_max_s,
        volume_min_bytes: rotation.volume_min_bytes,
        volume_max_bytes: rotation.volume_max_bytes,
    })
}

pub(crate) fn default_pool<C: Send + Sync + 'static>() -> Pool<C> {
    with_rotation(&crate::padding::OWN_TLS_ROTATION)
}
