pipeline {
  agent any
  environment { REPO = 'https://github.com/jamalyusuf11234-cloud/app3-secure-file-encryption.git' }
  stages {
    stage('Checkout') { steps { git branch: 'main', url: env.REPO } }
    stage('SAST - Bandit') { steps { sh '''
      docker run --rm --volumes-from jenkins -w "$WORKSPACE" python:3.12-slim sh -c "pip install -q bandit && bandit -r flask_app.py -f txt -o bandit-report.txt; bandit -r flask_app.py -lll"
    ''' } }
    stage('Build images') { steps { sh 'docker build -q -t app3-flask:ci -f flask_dockerfile . && docker build -q -t app3-nginx:ci -f nginx_dockerfile .' } }
    stage('Image scan - Trivy') { steps { sh '''
      for img in app3-flask:ci app3-nginx:ci; do
        docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy_cache:/root/.cache/ aquasec/trivy:latest image --skip-version-check --no-progress --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $img
      done
    ''' } }
    stage('Smoke test') { steps { sh '''
      docker run --rm --network host curlimages/curl:latest -sk -o /dev/null -w "%{http_code}" https://localhost/login | grep -q 200
      docker run --rm --network host curlimages/curl:latest -s -o /dev/null -w "%{http_code}" http://localhost/ | grep -q 301
      echo "HTTPS login page 200 and HTTP to HTTPS redirect 301: OK"
    ''' } }
    stage('DAST - ZAP baseline') { steps { sh '''
      docker run --rm --network host --volumes-from jenkins -u 0 ghcr.io/zaproxy/zaproxy:stable sh -c "rm -rf /zap/wrk && ln -s $WORKSPACE /zap/wrk && zap-baseline.py -t https://localhost -I -r zap-report.html"
    ''' } }
  }
  post { always { archiveArtifacts artifacts: '*-report.*', allowEmptyArchive: true } }
}
