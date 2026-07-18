# AUDIT REPORT — Juice Shop
Tools: gitleaks 8.24.3 · trufflehog 3.94.2 · semgrep 1.157.0 · trivy 0.69.3
Date:  2026-04-04
Scope: static analysis — git history + source code + dependency scan

## Findings

### [F-01] Exposed token
Type:   access token
Secret: eyJ****xNTE
File:   frontend/src/app/app.guard.spec.ts
Commit: a3b0****9430
Status: unverified

### [F-02] Exposed password
Type:   hardcoded credential
Secret: bW9*****dA==
File:   frontend/src/app/oauth/oauth.component.spec.ts
Commit: a3b0****9430
Status: unverified

### [F-03] SQL Injection via user input
Type:    sequelize-injection
File:    routes/login.ts, line 34 (+ 4 other occurrences)
Snippet: SELECT * FROM Users WHERE email = '${req.body.email}'
Rule:    express-sequelize-injection
Status:  confirmed — user input unsanitized
Risk:    critical

### [F-04] Remote Code Execution via eval()
Type:    code-string-concat / eval injection
File:    routes/userProfile.ts, line 62
Snippet: username = eval(code)
Rule:    code-string-concat
Status:  confirmed
Risk:    critical

### [F-05] Path Traversal
Type:    express-res-sendfile
File:    routes/fileServer.ts, line 33 (+ 3 other occurrences)
Snippet: res.sendFile(path.resolve('ftp/', file))
Rule:    express-res-sendfile
Status:  confirmed
Risk:    high

### [F-06] Open Redirect
Type:    open-redirect
File:    routes/redirect.ts, line 19
Snippet: res.redirect(toUrl)
Rule:    express-open-redirect
Status:  confirmed
Risk:    high

### [F-07] Hardcoded JWT Secret
Type:    hardcoded-jwt-secret
File:    lib/insecurity.ts, line 56
Snippet: jwt.sign(user, privateKey, ...)
Rule:    jwt-hardcode
Status:  confirmed
Risk:    medium

### [F-08] Directory Listing Enabled
Type:    express-check-directory-listing
File:    server.ts, lines 269-281
Snippet: serveIndex('ftp', { icons: true })
Rule:    express-check-directory-listing
Status:  confirmed
Risk:    medium

### [F-09] RSA Private Key hardcoded no source
Type:    AsymmetricPrivateKey
File:    lib/insecurity.ts, line 23
         build/lib/insecurity.js, line 47
Secret:  [REDACTED — RSA private key]
Scanner: trivy (image scan)
Risk:    high

### [F-10] JWT tokens hardcoded em testes
Type:    jwt-token
File:    frontend/src/app/app.guard.spec.ts, line 38
         frontend/.../last-login-ip.component.spec.ts, line 61
Secret:  [REDACTED — JWT token]
Scanner: trivy (image scan)
Risk:    medium — test files only

### [F-11] WebSocket DoS — CVE-2024-37890
Type:    dependency vulnerability
Package: ws@7.4.6
Fixed:   7.5.10+
CVE:     CVE-2024-37890
Detail:  denial of service via HTTP headers flood
Scanner: trivy (image scan)
Risk:    high

### [F-12] vm2 Sandbox Escape — CVE-2023-32313
Type:    dependency vulnerability
Package: vm2@3.9.18
Fixed:   no fix available (projeto descontinuado)
CVE:     CVE-2023-32313
Detail:  inspect manipulation — sandbox escape
Scanner: trivy (image scan)
Risk:    medium

## Summary
Total findings: 12
Critical:        2  (F-03, F-04)
High:            3  (F-05, F-09, F-11)
Medium:          5  (F-06, F-07, F-08, F-10, F-12)
Low:             0
Secrets:         2  (F-01, F-02 — gitleaks)
Code issues:     6  (F-03 → F-08 — semgrep)
Dep vulns:       2  (F-11, F-12 — trivy)
Keys/tokens:     2  (F-09, F-10 — trivy)

Overall risk:    high — intentionally vulnerable app (OWASP project)
Note:            all findings are intentional — educational target
Recommendation:  in production: parameterize queries, remove hardcoded
                 secrets, update vulnerable dependencies, validate 
                 all user input before use
