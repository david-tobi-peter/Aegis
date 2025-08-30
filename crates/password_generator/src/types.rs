use serde::{Serialize, Deserialize};
use crate::errors::{PasswordError};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasswordConfig {
  pub length: usize,
  pub include_uppercase: bool,
  pub include_lowercase: bool,
  pub include_numbers: bool,
  pub include_symbols: bool,
  pub exclude_ambiguous: bool,
  pub exclude_similar: bool,
  pub require_each_type: bool
}

impl Default for PasswordConfig {
  fn default() -> Self {
    Self {
      length: 16,
      include_uppercase: true,
      include_lowercase: true,
      include_numbers: true,
      include_symbols: true,
      exclude_ambiguous: false,
      exclude_similar: false,
      require_each_type: false
    }
  }
}

impl PasswordConfig {
  pub fn new(length: usize) -> Self {
    Self {
      length,
      ..Default::default()
    }
  }

  pub fn with_length(mut self, length: usize) -> Self {
    self.length = length;
    self
  }

  pub fn with_uppercase(mut self, include: bool) -> Self {
    self.include_uppercase = include;
    self
  }

  pub fn with_lowercase(mut self, include: bool) -> Self {
    self.include_lowercase = include;
    self
  }

  pub fn with_numbers(mut self, include: bool) -> Self {
    self.include_numbers = include;
    self
  }

  pub fn with_symbols(mut self, include: bool) -> Self {
        self.include_symbols = include;
        self
    }

  pub fn with_exclude_ambiguous(mut self, exclude: bool) -> Self {
      self.exclude_ambiguous = exclude;
      self
  }

  pub fn with_exclude_similar(mut self, exclude: bool) -> Self {
      self.exclude_similar = exclude;
      self
  }

  pub fn with_require_each_type(mut self, require: bool) -> Self {
      self.require_each_type = require;
      self
  }

  pub fn validate(&self) -> Result<(), PasswordError> {
    if self.length == 0 {
      return Err(PasswordError::LengthTooShort)
    }

    if self.length > 128 {
      return Err(PasswordError::LengthTooLong)
    }

    if self.require_each_type && (!self.include_uppercase || !self.include_lowercase || !self.include_numbers || !self.include_symbols) {
      return Err(PasswordError::InvalidConfig("You've enabled `require_each_type`, but have also excluded one or more character sets.".to_string()));
    }

    Ok(())
  }
}


#[cfg(test)]
mod tests {
  use super::*;
  use crate::errors::PasswordError;

  #[test]
  fn validate_valid_config() {
    let config = PasswordConfig::default();

    assert!(config.validate().is_ok());
  }

  #[test]
  fn validate_password_length_too_short() {
    let mut config = PasswordConfig::default();
    config.length = 0;

    let validation = config.validate();

    assert!(validation.is_err());
    assert_eq!(validation.unwrap_err(), PasswordError::LengthTooShort);
  }
}