#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PasswordError {
  #[error("Invalid password configuration: {0}")]
  InvalidConfig(String),

  #[error("Password generation failed: {0}")]
  GenerationError(String),

  #[error("Password length must be greater than 0")]
  LengthTooShort,

  #[error("Password length must be less than or equal to 128")]
  LengthTooLong
}