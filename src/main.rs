use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    mcpcheck::cli::run().await
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_version_matches_package() {
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.0");
    }
}
