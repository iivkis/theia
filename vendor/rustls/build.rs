//! This build script allows us to enable the `read_buf` language feature only
//! for Rust Nightly.
//!
//! See the comment in lib.rs to understand why we need this.

#[cfg_attr(feature = "read_buf", rustversion::not(nightly))]
fn main() {
    // The build script has no package-wide filesystem inputs. Cargo must
    // still validate its own compiler, features and this source file.
    println!("cargo:rerun-if-changed=build.rs");
}

#[cfg(feature = "read_buf")]
#[rustversion::nightly]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-cfg=read_buf");
}
