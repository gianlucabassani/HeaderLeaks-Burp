# Header Leaks Scanner

A Burp Suite extension that scans proxy history for HTTP response headers that leak server technology information.

## What it Does

Identifies hosts that disclose sensitive information through HTTP headers like:
- `Server`: Web server software and version
- `X-Powered-By`: Backend technology (PHP, ASP.NET, etc.)
- `X-AspNet-Version`: ASP.NET framework version
- And 20+ other information disclosure headers

## Installation

1. Build the extension:
```bash
   ./gradlew jar
```

2. Load in Burp Suite:
   - Go to **Extensions** → **Installed**
   - Click **Add**
   - Select `build/libs/HeaderLeaks.jar`
   - Click **Next**

## Usage

1. Browse websites through Burp's proxy
2. Go to the **Header Leaks** tab
3. Click **Scan Proxy History**
4. Review detected information disclosures

## Output Format
```
https://example.com/api/endpoint [POST]
Server: Apache/2.4.41 (Ubuntu)
X-Powered-By: PHP/7.4.3

https://internal.company.com/ [GET]
Server: Microsoft-IIS/10.0
X-AspNet-Version: 4.0.30319
```

## Development

Built with:
- Java 21
- Burp Montoya API 2025.12
- Gradle 9.2.1

### Building
```bash
./gradlew build    # Build and test
./gradlew jar      # Create JAR only
./gradlew clean    # Clean build artifacts
```

### Project Structure
```
HeaderLeaksScanner/
├── src/main/java/
│   └── Extension.java          # Main extension code
├── build.gradle.kts            # Build configuration
├── settings.gradle.kts         # Project name
└── README.md                   # This file
```

## Detected Headers

The scanner currently detects these information disclosure headers:

**Server Software:**
- Server
- X-Powered-By

**Framework Versions:**
- X-AspNet-Version
- X-AspNetMvc-Version
- X-PHP-Version

**CMS/Platform:**
- X-Generator
- X-Drupal-Cache
- X-Drupal-Dynamic-Cache

**Infrastructure:**
- X-Varnish
- X-Served-By
- X-Backend-Server

**Runtime:**
- X-Runtime
- X-Version
- X-Framework

**Debug/Development:**
- X-SourceFiles
- X-SourceMap

**Miscellaneous:**
- X-Mod-Pagespeed
- X-Page-Speed
- X-Turbo-Charged-By
- X-Redirect-By
- X-Pingback
- X-OWA-Version

## License

MIT

## Author

Created for security assessments and penetration testing.
