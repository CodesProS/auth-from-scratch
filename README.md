## Auth from Scratch

JWT authentication system built without any auth libraries.

**Key decisions:**
- Refresh tokens hashed with SHA256 before DB storage — 
  protects against DB breaches
- Token rotation on every refresh — detects stolen tokens
- HttpOnly cookies for refresh token — immune to XSS
- Access tokens in memory only — never localStorage
