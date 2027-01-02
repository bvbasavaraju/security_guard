use std::env;
use std::process;

use ace::container;

fn main() {
    if env::args().count() != 2 {
        eprintln!("Usage: ace <file>");
        process::exit(2);
    }

    let mut args = env::args().skip(1);
    let path = match args.next() {
        Some(path) => path,
        None => {
            eprintln!("Usage: ace <file>");
            process::exit(2);
        }
    };

    println!("{:?}", container::Kind::detect_from_path(path.as_str()));
}
