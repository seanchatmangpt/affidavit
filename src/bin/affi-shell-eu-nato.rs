fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    std::process::exit(affidavit::profile_shell::run(
        stdin.lock(),
        stdout.lock(),
        affidavit_core::profile::Profile::EuNatoHybrid,
    ));
}
