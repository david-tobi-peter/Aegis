use aegis_password_generator::{types::PasswordConfig};

fn main() {
    let config = PasswordConfig::default()
        .with_length(100)
        .with_require_each_type(false)
        .with_uppercase(true)
        .with_symbols(true) 
        .with_lowercase(true)
        .with_numbers(true);

    match config.validate() {
        Ok(_) => println!("Configuration is valid!"),
        Err(e) => eprintln!("Configuration error: {}", e),
    }

    match config.generate() {
        Ok(password) =>  println!("Generated password: {}", password),
        Err(err) => eprintln!("Password generation error: {}", err),
    }
}