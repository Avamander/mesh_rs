//! On-flash record schemas: the records shared with the host daemon from `mesh_core::records`, and the firmware-only
//! records beside them.

use alloc::vec::Vec;

use minicbor::{Decode, Encode};

// A build that names none of one module's records leaves that glob unused
#[allow(unused_imports)]
pub use mesh_core::records::*;

mod node;
#[allow(unused_imports)]
pub use self::node::*;
