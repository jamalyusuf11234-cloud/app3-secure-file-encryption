## CI security pipeline (Jenkins)
The `Jenkinsfile` runs on every build:
1. **Checkout** from this repository
2. **SAST – Bandit** on `flask_app.py` (fails on high-severity issues)
3. **Build** the Flask and Nginx images
4. **Image scan – Trivy**: the build fails on any fixable HIGH or CRITICAL vulnerability
5. **Smoke test**: HTTPS login page returns 200 and HTTP redirects to HTTPS (301)
6. **DAST – OWASP ZAP baseline** against https://localhost
7. Bandit and ZAP reports are archived as build artifacts
