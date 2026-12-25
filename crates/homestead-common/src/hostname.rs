use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HostnameError {
    #[error("hostname cannot be empty")]
    Empty,
    #[error("hostname exceeds Windows 15-character NetBIOS limit ({0} chars)")]
    TooLong(usize),
    #[error("hostname cannot start or end with a hyphen")]
    LeadingOrTrailingHyphen,
    #[error("hostname contains invalid character '{0}' (allowed: A-Z, a-z, 0-9, '-')")]
    InvalidChar(char),
    #[error("hostname cannot be entirely numeric")]
    AllNumeric,
}

/// Validates a Windows hostname according to NetBIOS + DNS rules:
/// - 1..=15 characters
/// - ASCII alphanumeric and '-' only
/// - no leading or trailing '-'
/// - cannot be all digits
pub fn validate_windows_hostname(name: &str) -> Result<(), HostnameError> {
    if name.is_empty() {
        return Err(HostnameError::Empty);
    }
    if name.len() > 15 {
        return Err(HostnameError::TooLong(name.len()));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(HostnameError::LeadingOrTrailingHyphen);
    }
    for ch in name.chars() {
        if !(ch.is_ascii_alphanumeric() || ch == '-') {
            return Err(HostnameError::InvalidChar(ch));
        }
    }
    if name.chars().all(|c| c.is_ascii_digit()) {
        return Err(HostnameError::AllNumeric);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_hostnames() {
        assert!(validate_windows_hostname("STUDY-PC").is_ok());
        assert!(validate_windows_hostname("pc1").is_ok());
        assert!(validate_windows_hostname("A").is_ok());
        assert!(validate_windows_hostname("123-pc").is_ok());
        assert!(validate_windows_hostname("kids-room-pc-01").is_ok());
    }

    #[test]
    fn invalid_hostnames() {
        assert_eq!(validate_windows_hostname(""), Err(HostnameError::Empty));
        assert_eq!(
            validate_windows_hostname("this-name-is-too-long"),
            Err(HostnameError::TooLong(21))
        );
        assert_eq!(
            validate_windows_hostname("-badstart"),
            Err(HostnameError::LeadingOrTrailingHyphen)
        );
        assert_eq!(
            validate_windows_hostname("badend-"),
            Err(HostnameError::LeadingOrTrailingHyphen)
        );
        assert_eq!(
            validate_windows_hostname("bad_char"),
            Err(HostnameError::InvalidChar('_'))
        );
        assert_eq!(
            validate_windows_hostname("bad space"),
            Err(HostnameError::InvalidChar(' '))
        );
        assert_eq!(
            validate_windows_hostname("123456"),
            Err(HostnameError::AllNumeric)
        );
    }
}
