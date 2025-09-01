use thiserror::Error;

/// An error that can occur during password generation or configuration.
#[derive(Debug, Error, PartialEq)]
pub enum PasswordError {
  /// Returned when the password configuration is invalid.
  #[error("Invalid password configuration: {0}")]
  InvalidConfig(String),

  /// Returned when password generation fails unexpectedly.
  #[error("Password generation failed: {0}")]
  GenerationError(String),

  /// Returned when the requested password length is 0.
  #[error("Password length must be greater than 0")]
  LengthTooShort,

  /// Returned when the requested password length exceeds 128.
  #[error("Password length must be less than or equal to 128")]
  LengthTooLong
}
