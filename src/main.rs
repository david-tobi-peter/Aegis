use password_generator::types::PasswordConfig;

fn main() {
    let config = PasswordConfig::default()
        .with_length(24)
        .with_uppercase(true);

    match config.validate() {
        Ok(_) => println!("Configuration is valid!"),
        Err(e) => eprintln!("Configuration error: {}", e),
    }
}
