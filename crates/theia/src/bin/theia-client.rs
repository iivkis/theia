#[path = "../executable.rs"]
mod executable;

fn main() {
    executable::main(Some(theia::product::Product::Client));
}
