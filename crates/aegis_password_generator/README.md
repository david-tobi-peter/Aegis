# aegis-password-generator

A secure, flexible, and highly configurable library for generating strong passwords. This crate is a core component of the Aegis project, designed to be simple, safe, and easy to integrate into any Rust application.

Features
Configurable Length: Generate passwords of any specified length.

Customizable Character Sets: Include or exclude uppercase, lowercase, numbers, and symbols.

Strict Requirements: Ensure the generated password contains at least one character from each specified type.

Battle-tested: Comprehensive tests ensure the integrity and security of the generated passwords.

Installation
To use aegis-password-generator in your project, add the following line to the [dependencies] section of your Cargo.toml file.

[dependencies]
aegis-password-generator = "0.1.0"

Usage
Here is a simple example of how to use the library to generate a password.

use aegis_password_generator::types::PasswordConfig;

```rust
fn main() {
  // Configure a password with a length of 16,
  // including all character types.
  let config = PasswordConfig::default()
    .with_length(16)
    .with_uppercase(true)
    .with_lowercase(true)
    .with_numbers(true)
    .with_symbols(true);

  match config.generate() {
    Ok(password) => {
        println!("Generated password: {}", password);
    },
    Err(e) => {
        eprintln!("Error generating password: {}", e);
    }
  }
}
```

License
This project is licensed under either of the following licenses, at your option:

Apache License, Version 2.0 (LICENSE-APACHE)

MIT license (LICENSE-MIT)
