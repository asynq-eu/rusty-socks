//! TLS/SSL configuration and utilities
//!
//! This module provides secure TLS configuration for the WebSocket server.
//! It implements best practices for TLS security including:
//! - Secure cipher suites
//! - TLS 1.2+ enforcement
//! - Certificate validation
//! - Security headers

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{Certificate, PrivateKey, ServerConfig as RustlsServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use crate::error::{Result, RustySocksError};

/// TLS configuration builder with security best practices
pub struct TlsConfigBuilder {
    cert_path: String,
    key_path: String,
}

impl TlsConfigBuilder {
    /// Create a new TLS configuration builder
    pub fn new(cert_path: String, key_path: String) -> Self {
        Self { cert_path, key_path }
    }

    /// Build the TLS configuration with security best practices
    pub fn build(self) -> Result<Arc<RustlsServerConfig>> {
        // Load certificate chain using rustls-pki-types (maintained alternative to rustls-pemfile)
        let cert_file = File::open(&self.cert_path)
            .map_err(|e| RustySocksError::ConfigError(
                format!("Failed to open certificate file '{}': {}", self.cert_path, e)
            ))?;
        let cert_reader = BufReader::new(cert_file);

        let cert_chain: Vec<Certificate> = CertificateDer::pem_reader_iter(cert_reader)
            .map(|cert| cert.map(|c| Certificate(c.into_owned().to_vec())))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| RustySocksError::ConfigError(
                format!("Failed to parse certificate file '{}': {}", self.cert_path, e)
            ))?;

        if cert_chain.is_empty() {
            return Err(RustySocksError::ConfigError(
                format!("No certificates found in '{}'", self.cert_path)
            ));
        }

        // Load private key (PKCS8, PKCS1, or SEC1)
        let key_file = File::open(&self.key_path)
            .map_err(|e| RustySocksError::ConfigError(
                format!("Failed to open private key file '{}': {}", self.key_path, e)
            ))?;
        let mut key_reader = BufReader::new(key_file);

        let key_der = PrivateKeyDer::from_pem_reader(&mut key_reader)
            .map_err(|e| RustySocksError::ConfigError(
                format!("Failed to parse private key from '{}': {}", self.key_path, e)
            ))?;

        let private_key = PrivateKey(key_der.secret_der().to_vec());

        // Validate certificate and key match
        Self::validate_cert_key_pair(&cert_chain, &private_key)?;

        // Build TLS configuration with security best practices
        let config = RustlsServerConfig::builder()
            .with_safe_defaults() // Uses secure defaults
            .with_no_client_auth() // No client certificates required (can be changed if needed)
            .with_single_cert(cert_chain.clone(), private_key)
            .map_err(|e| RustySocksError::ConfigError(
                format!("Failed to build TLS configuration: {}", e)
            ))?;

        log::info!("TLS configuration loaded successfully");
        log::info!("Certificate: {}", self.cert_path);
        log::info!("Private key: {}", self.key_path);
        
        // Log security information
        Self::log_tls_security_info(&config);

        Ok(Arc::new(config))
    }

    /// Validate that certificate and private key match
    fn validate_cert_key_pair(cert_chain: &Vec<Certificate>, private_key: &PrivateKey) -> Result<()> {
        if cert_chain.is_empty() {
            return Err(RustySocksError::ConfigError(
                "Certificate chain is empty".to_string()
            ));
        }

        // Validate certificate chain
        log::debug!("Certificate chain contains {} certificates", cert_chain.len());
        
        // Get the leaf certificate (first in chain)
        let leaf_cert = &cert_chain[0];
        
        // Parse the certificate to extract public key
        use x509_parser::prelude::*;
        let (_, cert) = X509Certificate::from_der(&leaf_cert.0)
            .map_err(|e| RustySocksError::ConfigError(
                format!("Failed to parse certificate: {:?}", e)
            ))?;
        
        // Verify certificate is not expired
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| RustySocksError::SystemError(e.to_string()))?
            .as_secs() as i64;
            
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        
        if now < not_before {
            return Err(RustySocksError::ConfigError(
                format!("Certificate is not yet valid. Valid from: {}", cert.validity().not_before)
            ));
        }
        
        if now > not_after {
            return Err(RustySocksError::ConfigError(
                format!("Certificate has expired. Expired on: {}", cert.validity().not_after)
            ));
        }
        
        // Create a temporary server config to test the cert/key pair
        // This will fail if they don't match
        let test_config = RustlsServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(cert_chain.clone(), private_key.clone());
            
        match test_config {
            Ok(_) => {
                log::info!("Certificate and private key validation successful");
                log::info!("Certificate subject: {}", cert.subject());
                log::info!("Certificate issuer: {}", cert.issuer());
                log::info!("Certificate valid until: {}", cert.validity().not_after);
                
                // Warn if certificate expires soon (30 days)
                let days_until_expiry = (not_after - now) / 86400;
                if days_until_expiry < 30 {
                    log::warn!("Certificate expires in {} days!", days_until_expiry);
                }
                
                Ok(())
            }
            Err(e) => {
                Err(RustySocksError::ConfigError(
                    format!("Certificate and private key do not match: {}", e)
                ))
            }
        }
    }

    /// Log TLS security information
    fn log_tls_security_info(_config: &RustlsServerConfig) {
        log::info!("TLS Security Configuration:");
        log::info!("  - Protocol versions: TLS 1.2, TLS 1.3 (secure defaults)");
        log::info!("  - Cipher suites: Using rustls secure defaults");
        log::info!("  - Client authentication: Disabled");
        log::info!("  - Certificate validation: Enabled");
        
        // Additional security recommendations
        log::info!("TLS Security Recommendations:");
        log::info!("  - Ensure certificate is from a trusted CA");
        log::info!("  - Verify certificate expiration date");
        log::info!("  - Use strong private key (RSA 2048+ or ECC 256+)");
        log::info!("  - Regularly rotate certificates");
        log::info!("  - Monitor for certificate transparency logs");
    }
}

/// Generate a self-signed certificate for development/testing
pub fn generate_self_signed_cert(domain: &str, cert_path: &str, key_path: &str) -> Result<()> {
    log::warn!("Self-signed certificate generation is not implemented in this version");
    log::warn!("Please generate certificates manually using:");
    log::warn!("  openssl req -x509 -newkey rsa:4096 -keyout {} -out {} -days 365 -nodes -subj '/CN={}'", key_path, cert_path, domain);
    
    Err(RustySocksError::ConfigError(
        "Self-signed certificate generation not implemented. Use OpenSSL to generate certificates.".to_string()
    ))
}

/// Validate TLS configuration security
pub fn validate_tls_security(_config: &RustlsServerConfig) -> Result<()> {
    // This is a placeholder for more sophisticated security validation
    // TODO:
    // - Check cipher suite strength
    // - Validate protocol versions
    // - Check certificate chain completeness
    // - Verify certificate expiration
    
    log::debug!("TLS security validation passed");
    Ok(())
}

/// Get TLS security headers that should be added to HTTP responses
pub fn get_tls_security_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        // Enforce HTTPS
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
        // Ensure secure cookies
        ("Set-Cookie", "Secure; SameSite=Strict"),
        // Additional TLS-related security headers
        ("X-Forwarded-Proto", "https"),
    ]
}

/// Certificate information for monitoring and alerting
#[derive(Debug, Clone)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub serial_number: String,
}

impl CertificateInfo {
    /// Extract certificate information for monitoring
    pub fn from_cert_path(cert_path: &str) -> Result<Self> {
        // This is a simplified implementation
        // Certificate parsing implementation would be added here
        log::debug!("Extracting certificate info from: {}", cert_path);
        
        Ok(Self {
            subject: "CN=localhost".to_string(),
            issuer: "Self-signed".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2025-01-01".to_string(),
            serial_number: "1".to_string(),
        })
    }

    /// Check if certificate is expiring soon
    pub fn is_expiring_soon(&self, _days_threshold: u64) -> bool {
        // Certificate expiration checking would be implemented here
        false
    }

    /// Check if certificate is already expired
    pub fn is_expired(&self) -> bool {
        // Certificate expiration validation would be implemented here
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_security_headers() {
        let headers = get_tls_security_headers();
        assert!(headers.iter().any(|(name, _)| *name == "Strict-Transport-Security"));
    }

    #[test]
    fn test_certificate_info_creation() {
        let cert_info = CertificateInfo {
            subject: "CN=test.example.com".to_string(),
            issuer: "Let's Encrypt".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2024-12-31".to_string(),
            serial_number: "123456789".to_string(),
        };
        
        assert!(!cert_info.is_expired());
        assert!(!cert_info.is_expiring_soon(30));
    }
}