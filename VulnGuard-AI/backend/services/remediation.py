"""VulnGuard AI - Remediation Recommendation Service"""
import logging
import re

logger = logging.getLogger(__name__)

# CWE Top 25 Guidance Registry
CWE_GUIDANCE = {
    'CWE-89': {
        'name': 'Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Implement Parameterized Queries and Prepared Statements',
                'details': 'Use parameterized queries, prepared statements, or an approved ORM for all database operations. Never concatenate untrusted user input directly into SQL strings.',
                'priority_offset': 0
            },
            {
                'action': 'Apply Least Privilege Database Accounts',
                'details': 'Ensure the database user account utilized by the application has minimal necessary privileges. Restrict administrative permissions such as DROP, ALTER, and access to system catalogs.',
                'priority_offset': 1
            },
            {
                'action': 'Deploy Web Application Firewall (WAF) SQLi Inspection Rules',
                'details': 'Enable WAF signature sets and behavioral inspection targeting SQL injection syntax patterns as an immediate defense-in-depth layer.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-79': {
        'name': 'Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Context-Aware Output Encoding',
                'details': 'Implement contextual HTML, JavaScript, and CSS output encoding on all user-supplied data before rendering it in the browser.',
                'priority_offset': 0
            },
            {
                'action': 'Enforce Strict Content Security Policy (CSP)',
                'details': "Configure HTTP header 'Content-Security-Policy' with restrictive script-src directives (disallowing 'unsafe-inline' and 'unsafe-eval') to neutralize script execution.",
                'priority_offset': 1
            },
            {
                'action': 'Set HttpOnly and SameSite Flags on Session Cookies',
                'details': "Ensure all authentication and session tokens are flagged with 'HttpOnly; Secure; SameSite=Strict' to protect session cookies from unauthorized JavaScript access.",
                'priority_offset': 1
            }
        ]
    },
    'CWE-78': {
        'name': 'Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Avoid Shell Execution Functions',
                'details': 'Replace direct system shell invocations (e.g. system, popen, exec) with native programming language APIs that do not invoke a command interpreter.',
                'priority_offset': 0
            },
            {
                'action': 'Strict Allowlist Input Validation for Arguments',
                'details': 'If command-line utilities must be called, enforce strict alphanumeric allowlist validation on all input parameters and pass arguments as separate array elements rather than a concatenated string.',
                'priority_offset': 0
            },
            {
                'action': 'Sandboxing and Privilege Demotion',
                'details': 'Run the application process within a sandboxed container with restricted capabilities (e.g., dropping CAP_SYS_ADMIN, running as an unprivileged service account).',
                'priority_offset': 1
            }
        ]
    },
    'CWE-190': {
        'name': 'Integer Overflow or Wraparound',
        'category': 'Memory Safety & Arithmetic Validation',
        'actions': [
            {
                'action': 'Perform Arithmetic Boundary Checking',
                'details': 'Implement explicit pre-condition checks before arithmetic operations to verify that operands cannot exceed minimum or maximum integer bounds.',
                'priority_offset': 0
            },
            {
                'action': 'Use Safe Math Libraries or Overflow-Checked Types',
                'details': 'Adopt language features, compiler flags (e.g., -ftrapv or -fsanitize=integer), or verified safe math libraries that trigger exceptions on arithmetic wrap-around.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-22': {
        'name': 'Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)',
        'category': 'File System Security & Input Validation',
        'actions': [
            {
                'action': 'Normalize and Validate Path Canonicalization',
                'details': 'Resolve paths to canonical form (e.g., realpath) and strictly verify that the resulting destination resides within the intended base directory.',
                'priority_offset': 0
            },
            {
                'action': 'Use Indirect File References (Index Mapping)',
                'details': 'Avoid exposing direct filesystem path strings to clients; use non-sequential reference IDs mapped internally to approved storage locations.',
                'priority_offset': 1
            },
            {
                'action': 'Apply Chroot or Containerized Mount Restrictions',
                'details': 'Restrict the process filesystem access using container read-only mounts or chroot jail environments.',
                'priority_offset': 2
            }
        ]
    },
    'CWE-352': {
        'name': 'Cross-Site Request Forgery (CSRF)',
        'category': 'Application Defense & Authentication',
        'actions': [
            {
                'action': 'Implement Anti-CSRF Synchronizer Tokens',
                'details': 'Include unpredictable, cryptographically random, per-session anti-CSRF tokens in all state-changing HTTP requests (POST, PUT, DELETE, PATCH).',
                'priority_offset': 0
            },
            {
                'action': "Configure 'SameSite=Lax' or 'SameSite=Strict' Cookies",
                'details': "Configure SameSite cookie attributes on session identifiers to prevent browsers from automatically attaching credentials to cross-site requests.",
                'priority_offset': 1
            },
            {
                'action': 'Verify Origin and Referer Headers',
                'details': 'Enforce server-side validation of Origin and Referer HTTP request headers to reject unexpected cross-origin requests.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-434': {
        'name': 'Unrestricted Upload of File with Dangerous Type',
        'category': 'File System Security & Input Validation',
        'actions': [
            {
                'action': 'Enforce Strict File Extension and MIME Type Allowlisting',
                'details': 'Validate uploaded files against a strict allowlist of allowed extensions and verify file magic headers (not just client-provided Content-Type header).',
                'priority_offset': 0
            },
            {
                'action': 'Store Uploaded Files Outside the Web Document Root',
                'details': 'Store all user-uploaded files on an external object storage bucket or non-executable directory outside the public web root.',
                'priority_offset': 0
            },
            {
                'action': 'Sanitize Filenames and Scan for Malware',
                'details': 'Generate new random filenames (UUIDs) upon save and pass incoming uploads through automated antivirus and anti-malware scanning engines.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-306': {
        'name': 'Missing Authentication for Critical Function',
        'category': 'Access Control & Authentication',
        'actions': [
            {
                'action': 'Enforce Server-Side Authentication Gates on All Endpoints',
                'details': 'Verify that every administrative or sensitive functionality route is protected by a mandatory server-side authentication middleware filter.',
                'priority_offset': 0
            },
            {
                'action': 'Adopt Zero Trust API Architecture',
                'details': 'Require valid, signed cryptographic tokens (e.g., JWT, OAuth 2.0 bearer tokens) verified on each request, ensuring no internal endpoints are exposed without validation.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-502': {
        'name': 'Deserialization of Untrusted Data',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Replace Native Deserialization with Safe Formats',
                'details': 'Avoid language-native serialization mechanisms (e.g., Java Serialization, Python pickle, PHP unserialize). Migrate to standard data interchange formats such as JSON or Protocol Buffers.',
                'priority_offset': 0
            },
            {
                'action': 'Implement Strict Class Type Allowlisting and Object Signing',
                'details': 'If deserialization cannot be avoided immediately, enforce strict class allowlists (e.g., SerialKiller, custom Look-Ahead ObjectInputStream) and sign serialized blobs with cryptographic HMAC.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-287': {
        'name': 'Improper Authentication',
        'category': 'Access Control & Authentication',
        'actions': [
            {
                'action': 'Standardize on Verified Authentication Frameworks',
                'details': 'Do not build custom authentication logic. Utilize established, peer-reviewed identity libraries (e.g. OpenID Connect, OAuth 2.0, SAML 2.0).',
                'priority_offset': 0
            },
            {
                'action': 'Mandate Multi-Factor Authentication (MFA)',
                'details': 'Require phishing-resistant MFA (FIDO2/WebAuthn or TOTP) for all user authentication flows, particularly for privileged administrative access.',
                'priority_offset': 0
            },
            {
                'action': 'Implement Account Lockout and Rate Limiting',
                'details': 'Enforce brute-force protections, including progressive delays, rate limiting, and CAPTCHA mechanisms on failed authentication attempts.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-476': {
        'name': 'NULL Pointer Dereference',
        'category': 'Memory Safety & Application Stability',
        'actions': [
            {
                'action': 'Add Explicit Null Checks Before Pointer Access',
                'details': 'Verify pointer validity and return values from memory allocation or object retrieval routines prior to dereferencing.',
                'priority_offset': 1
            },
            {
                'action': 'Adopt Modern Null-Safe Types and Compiler Checks',
                'details': 'Utilize smart pointers (e.g., std::unique_ptr, std::shared_ptr) or optional types, and enable static analysis warning flags (-Wnull-dereference).',
                'priority_offset': 2
            }
        ]
    },
    'CWE-798': {
        'name': 'Use of Hard-coded Credentials',
        'category': 'Access Control & Key Management',
        'actions': [
            {
                'action': 'Extract Credentials into Enterprise Secrets Manager',
                'details': 'Immediately rotate all exposed keys, tokens, and passwords. Migrate credentials to an enterprise secret management service (e.g., HashiCorp Vault, AWS Secrets Manager, Azure Key Vault).',
                'priority_offset': 0
            },
            {
                'action': 'Implement Pre-Commit Secret Scanning',
                'details': 'Deploy automated secret detection tools (e.g., git-secrets, TruffleHog, Gitleaks) in CI/CD pipelines and developer pre-commit hooks.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-119': {
        'name': 'Improper Restriction of Operations within the Bounds of a Memory Buffer',
        'category': 'Memory Safety & Systems Hardening',
        'actions': [
            {
                'action': 'Migrate to Memory-Safe Languages or Safe Buffer APIs',
                'details': 'Replace unsafe string and memory copy functions (strcpy, sprintf, gets) with bounded alternatives (strncpy, snprintf) or migrate critical modules to memory-safe languages.',
                'priority_offset': 0
            },
            {
                'action': 'Enable Operating System and Compiler Memory Protections',
                'details': 'Recompile binaries with Address Space Layout Randomization (ASLR), Data Execution Prevention (DEP/NX), and Stack Canaries (-fstack-protector-strong).',
                'priority_offset': 0
            }
        ]
    },
    'CWE-125': {
        'name': 'Out-of-bounds Read',
        'category': 'Memory Safety & Systems Hardening',
        'actions': [
            {
                'action': 'Enforce Buffer Length Boundaries',
                'details': 'Ensure all reads verify that the target offset and length stay strictly within allocated buffer boundaries before accessing data.',
                'priority_offset': 0
            },
            {
                'action': 'Utilize AddressSanitizer in Test Suites',
                'details': 'Build and execute automated test suites with AddressSanitizer (ASan) enabled to detect and eliminate out-of-bounds memory accesses.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-787': {
        'name': 'Out-of-bounds Write',
        'category': 'Memory Safety & Systems Hardening',
        'actions': [
            {
                'action': 'Strict Bounds Verification on Memory Writes',
                'details': 'Validate that the write index and data length do not exceed the destination buffer size under any input condition.',
                'priority_offset': 0
            },
            {
                'action': 'Compile with Stack Protection and Control Flow Guard',
                'details': 'Enable compiler stack canaries, Control Flow Guard (CFG) or shadow stacks to mitigate exploitation of memory write vulnerabilities.',
                'priority_offset': 0
            }
        ]
    },
    'CWE-20': {
        'name': 'Improper Input Validation',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Enforce Strict Schema Allowlist Validation',
                'details': 'Implement strict server-side schema validation (type, length, character set, format) on all incoming client parameters.',
                'priority_offset': 0
            },
            {
                'action': 'Reject Unexpected Input Fields',
                'details': 'Configure deserializers and parsers to reject unrecognized properties and malformed structures rather than attempting best-effort parsing.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-200': {
        'name': 'Exposure of Sensitive Information to Unauthorized Actor',
        'category': 'Information Disclosure & Privacy',
        'actions': [
            {
                'action': 'Disable Verbose Debug Errors and Stack Traces',
                'details': 'Ensure production environments return generic error messages to clients while logging detailed diagnostics only to secure internal logging facilities.',
                'priority_offset': 1
            },
            {
                'action': 'Mask and Redact Sensitive Data at Rest and in Transit',
                'details': 'Redact PII, tokens, and confidential business data from API responses, client storage, and standard application logs.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-862': {
        'name': 'Missing Authorization',
        'category': 'Access Control & Authorization',
        'actions': [
            {
                'action': 'Enforce Role-Based Access Control (RBAC) on Every Action',
                'details': 'Verify that every controller action, mutation, and query checks the caller identity against required permissions and tenant boundaries.',
                'priority_offset': 0
            },
            {
                'action': 'Implement Object-Level Authorization Checks',
                'details': 'Verify that the authenticated subject explicitly possesses the right to read or modify the requested specific record identifier.',
                'priority_offset': 0
            }
        ]
    },
    'CWE-863': {
        'name': 'Incorrect Authorization',
        'category': 'Access Control & Authorization',
        'actions': [
            {
                'action': 'Centralize Authorization Logic',
                'details': 'Adopt a centralized policy enforcement point (e.g., Open Policy Agent, attribute-based access control engine) rather than fragmented ad-hoc condition checks.',
                'priority_offset': 0
            },
            {
                'action': 'Verify Tenancy and Ownership Assertions',
                'details': 'Always scope database lookup queries to the authenticated tenant/organization context to prevent cross-tenant privilege elevation.',
                'priority_offset': 0
            }
        ]
    },
    'CWE-918': {
        'name': 'Server-Side Request Forgery (SSRF)',
        'category': 'Network & Application Defense',
        'actions': [
            {
                'action': 'Enforce Destination IP and Domain Allowlist',
                'details': 'Validate and restrict outgoing network requests to an explicit allowlist of authorized hostnames. Block requests resolving to private IP ranges (RFC 1918, RFC 3927 cloud metadata).',
                'priority_offset': 0
            },
            {
                'action': 'Block Access to Cloud Instance Metadata Services',
                'details': 'Block server egress to 169.254.169.254 and enforce IMDSv2 (session-oriented token requirement) for cloud workloads.',
                'priority_offset': 0
            },
            {
                'action': 'Isolate Egress Traffic via Dedicated Proxy',
                'details': 'Route server-initiated outbound HTTP traffic through a dedicated forward proxy with domain inspection and logging.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-611': {
        'name': 'Improper Restriction of XML External Entity Reference (XXE)',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Disable DTD and External Entity Resolution',
                'details': "Configure XML parsers to completely disable DTDs (disallow-doctype-decl), external entity resolution (external-general-entities = false), and XInclude.",
                'priority_offset': 0
            },
            {
                'action': 'Migrate XML Interfaces to JSON or Protocol Buffers',
                'details': 'Where feasible, migrate legacy XML-based APIs and data ingest pipelines to JSON schemas or binary serialization formats.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-269': {
        'name': 'Improper Privilege Management',
        'category': 'Access Control & System Hardening',
        'actions': [
            {
                'action': 'Enforce Separation of Duties and Least Privilege',
                'details': 'Decompose administrative roles into granular privileges. Prevent single accounts from performing high-risk operations without multi-party authorization.',
                'priority_offset': 0
            },
            {
                'action': 'Drop Elevated Privileges Immediately Post-Initialization',
                'details': 'If a service requires elevated privileges to bind low ports, drop privileges immediately after startup and run as an unprivileged user.',
                'priority_offset': 1
            }
        ]
    },
    'CWE-319': {
        'name': 'Cleartext Transmission of Sensitive Information',
        'category': 'Cryptographic Security & Transport',
        'actions': [
            {
                'action': 'Mandate TLS 1.3 with Strong Cipher Suites',
                'details': 'Enforce HTTPS and TLS 1.3 encryption across all communication endpoints. Disable legacy protocols (SSLv3, TLS 1.0, TLS 1.1) and weak ciphers.',
                'priority_offset': 0
            },
            {
                'action': 'Enable HTTP Strict Transport Security (HSTS)',
                'details': "Configure HSTS response headers ('max-age=63072000; includeSubDomains; preload') to guarantee browsers always connect over encrypted channels.",
                'priority_offset': 1
            }
        ]
    },
    'CWE-327': {
        'name': 'Use of a Broken or Risky Cryptographic Algorithm',
        'category': 'Cryptographic Security & Transport',
        'actions': [
            {
                'action': 'Upgrade to Modern Approved Cryptographic Algorithms',
                'details': 'Replace legacy or broken algorithms (MD5, SHA-1, DES, 3DES, RC4) with standard NIST-approved algorithms such as AES-GCM (256-bit), SHA-256/SHA-512, or Ed25519.',
                'priority_offset': 0
            },
            {
                'action': 'Use Verified High-Level Crypto Libraries',
                'details': 'Avoid custom cryptographic protocol implementations. Utilize standard vetted libraries (e.g. libsodium, cryptography.io, Web Crypto API).',
                'priority_offset': 1
            }
        ]
    },
    'CWE-77': {
        'name': 'Improper Neutralization of Special Elements used in a Command (Command Injection)',
        'category': 'Application Defense & Secure Coding',
        'actions': [
            {
                'action': 'Refactor to Direct Internal APIs',
                'details': 'Replace external command execution with direct internal runtime APIs and libraries that do not trigger an OS shell interpreter.',
                'priority_offset': 0
            },
            {
                'action': 'Apply Strict Input Allowlisting',
                'details': 'Validate all user parameters against an uncompromising alphanumeric allowlist prior to execution.',
                'priority_offset': 0
            }
        ]
    }
}


def normalize_cwe_id(cwe_id):
    """
    Normalize various CWE representations (e.g. '89', 'cwe-89', 'CWE89') into standard 'CWE-XX' format.

    Args:
        cwe_id (str): Raw CWE identifier

    Returns:
        str: Standardized format like 'CWE-89', or empty string if invalid
    """
    if not cwe_id:
        return ''
    raw = str(cwe_id).strip().upper()
    match = re.search(r'(\d+)', raw)
    if match:
        return f"CWE-{match.group(1)}"
    return raw


def get_cwe_guidance(cwe_id):
    """
    Retrieve remediation guidance for a specific CWE identifier covering the Top 25 CWEs.

    Args:
        cwe_id (str): The CWE identifier (e.g., 'CWE-89', 'CWE-79')

    Returns:
        dict: CWE name, category, and list of recommended action objects,
              or a default defensive guidance dict if not in top 25 registry.
    """
    normalized = normalize_cwe_id(cwe_id)
    if normalized in CWE_GUIDANCE:
        return CWE_GUIDANCE[normalized]

    # Default fallback guidance for unmapped or generic CWEs
    return {
        'name': f'General Security Weakness ({normalized or "Unspecified"})',
        'category': 'Defensive Hardening & Input Sanitization',
        'actions': [
            {
                'action': 'Apply Defensive Input Validation and Output Encoding',
                'details': 'Enforce strict schema-based input validation and output encoding across all data processing boundaries.',
                'priority_offset': 1
            },
            {
                'action': 'Enforce Principle of Least Privilege',
                'details': 'Ensure affected components run with minimal necessary operating system and service privileges.',
                'priority_offset': 1
            }
        ]
    }


def generate_recommendations(vuln_dict):
    """
    Generate prioritized, actionable remediation recommendations tailored to vulnerability characteristics.

    Considers:
    - Severity (CRITICAL, HIGH, MEDIUM, LOW)
    - CWE identifier (Top 25 weaknesses)
    - Attack vector (NETWORK, ADJACENT_NETWORK, LOCAL, PHYSICAL)
    - Product / Vendor metadata (never inventing arbitrary version numbers)
    - Authentication / Complexity requirements

    Args:
        vuln_dict (dict or object): Vulnerability data with severity, cwe_id, vendor,
                                    product, attack_vector, etc.

    Returns:
        list of dicts: Ordered recommendations with:
                       [{'priority': int (1-5), 'action': str, 'details': str, 'category': str}, ...]
    """
    # Support dict or SQLAlchemy model instance
    if hasattr(vuln_dict, 'to_dict'):
        data = vuln_dict.to_dict()
    elif isinstance(vuln_dict, dict):
        data = dict(vuln_dict)
    else:
        data = {}

    severity = str(data.get('cvss_severity', '') or data.get('predicted_severity', '') or 'MEDIUM').strip().upper()
    cwe_id = str(data.get('cwe_id', '') or '')
    product = str(data.get('product', '') or '').strip()
    vendor = str(data.get('vendor', '') or '').strip()
    attack_vector = str(data.get('attack_vector', '') or '').strip().upper()
    privileges = str(data.get('privileges_required', '') or '').strip().upper()

    recommendations = []

    # Map base priority from severity
    # 1: Immediate/Critical (within 24 hours)
    # 2: High priority (within 72 hours)
    # 3: Medium priority (within 14 days)
    # 4: Low priority (routine patch cycle)
    # 5: Informational hardening
    severity_base_priority = {
        'CRITICAL': 1,
        'HIGH': 2,
        'MEDIUM': 3,
        'LOW': 4
    }.get(severity, 3)

    target_product_desc = f"{vendor} {product}".strip() if (vendor or product) else "the affected software component"

    # 1. Patch & Upgrade Recommendation (Strictly without inventing version numbers)
    patch_priority = severity_base_priority
    recommendations.append({
        'priority': patch_priority,
        'action': f"Deploy Official Vendor Security Update for {target_product_desc}",
        'details': (
            f"Review official security advisories released by {vendor or 'the vendor'} and deploy the latest "
            f"verified stable patch or upgraded release for {target_product_desc}. "
            "Verify package signatures and stage updates in a pre-production testing environment prior to live deployment."
        ),
        'category': 'Patch Management'
    })

    # 2. CWE-Specific Remediation Guidance
    cwe_info = get_cwe_guidance(cwe_id)
    cwe_category = cwe_info.get('category', 'Application Defense & Secure Coding')
    for item in cwe_info.get('actions', []):
        computed_priority = min(5, max(1, severity_base_priority + item.get('priority_offset', 0)))
        recommendations.append({
            'priority': computed_priority,
            'action': item['action'],
            'details': item['details'],
            'category': cwe_category
        })

    # 3. Network & Exposure Countermeasures
    if attack_vector in ['NETWORK', '']:
        net_priority = min(5, max(1, severity_base_priority))
        recommendations.append({
            'priority': net_priority,
            'action': 'Restrict Perimeter Network Ingress and Filter Untrusted Traffic',
            'details': (
                f"Isolate access to {target_product_desc} behind strict security group rules, firewalls, or VPN boundaries. "
                "Block untrusted external public network access to non-essential management and application ports."
            ),
            'category': 'Network & Access Control'
        })
        recommendations.append({
            'priority': min(5, net_priority + 1),
            'action': 'Deploy Web Application Firewall (WAF) and IDS/IPS Signatures',
            'details': (
                "Configure edge WAF and intrusion detection/prevention systems (IDS/IPS) with updated threat signatures "
                "and behavioral rate-limiting rules targeting exploit attempts against this component."
            ),
            'category': 'Network & Access Control'
        })
    elif attack_vector in ['LOCAL', 'PHYSICAL']:
        recommendations.append({
            'priority': min(5, severity_base_priority + 1),
            'action': 'Enforce Host-Level Hardening and Local Access Controls',
            'details': (
                f"Restrict local user shell access to the host running {target_product_desc}. "
                "Enforce strict file permissions and ensure unprivileged users cannot execute local maintenance utilities."
            ),
            'category': 'Network & Access Control'
        })

    # 4. Authentication and Privilege Controls
    if privileges in ['NONE', 'LOW', '']:
        recommendations.append({
            'priority': min(5, severity_base_priority + 1),
            'action': 'Enforce Strong Multi-Factor Authentication & Session Validation',
            'details': (
                "Require robust multi-factor authentication (MFA) and enforce session re-validation before granting access "
                "to any operational endpoints associated with this service."
            ),
            'category': 'Access Control & Authentication'
        })

    # 5. Monitoring & Threat Detection
    detection_priority = min(5, max(1, severity_base_priority + 1))
    recommendations.append({
        'priority': detection_priority,
        'action': 'Configure SIEM Detection Rules and Audit Logging',
        'details': (
            f"Enable audit and transaction logging for {target_product_desc}. "
            "Ingest logs into your centralized SIEM/EDR platform to alert security operations teams on anomalous activity, "
            "unusual command executions, or spike in authorization failures."
        ),
        'category': 'Detection & Monitoring'
    })

    # Sort recommendations by priority (1 = highest urgency, 5 = lowest)
    recommendations.sort(key=lambda r: r['priority'])

    return recommendations
