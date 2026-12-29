// ============================================================================
//  Stage 1 — Security Gate pipeline (Jenkins)
//  Tailored to THIS project: a static site (report/*.html) with a reference
//  secure-code baseline (secure-starter/) and local scanners (check-code.sh).
//
//  No release publishes until every applicable gate passes. A failing gate
//  stops the build and names the exact item to fix. The gates marked [APP-REPO]
//  are the full 7-gate template for an application pipeline — enable them when
//  this pattern is applied to a service repo (deps / IaC / IAM).
// ============================================================================
pipeline {
    agent any
    options { timestamps(); disableConcurrentBuilds() }

    stages {

        stage('Checkout') {
            steps { checkout scm }
        }

        // ---- GATE 1 · Secrets scan ------------------------------------------
        stage('Gate 1 · Secrets scan') {
            steps {
                echo 'No private keys/passwords/tokens in code (gitleaks).'
                // Public Firebase web key + documented EXAMPLE secrets are
                // allow-listed in .gitleaks.toml so only REAL secrets fail.
                sh 'gitleaks detect --source . --no-banner --redact --config .gitleaks.toml'
            }
        }

        // ---- GATE 2 · Page & link integrity ---------------------------------
        stage('Gate 2 · Link & page integrity') {
            steps {
                echo 'Every internal link/src in report/*.html must resolve.'
                sh 'python3 tools/check_links.py report'
            }
        }

        // ---- GATE 3 · Secure-baseline code scan -----------------------------
        stage('Gate 3 · ARTEX pattern scan') {
            steps {
                echo 'Reference app code (secure-starter/) must stay clean.'
                sh 'bash check-code.sh secure-starter | tee artex-scan.txt'
            }
        }

        // ---- GATE 4 · Exposed content / prod config -------------------------
        stage('Gate 4 · No private secrets / debug left on') {
            steps {
                sh '''
                  set -e
                  hits=$(grep -rInE 'sk_live_[0-9A-Za-z]{20,}' report secure-starter | grep -vi EXAMPLE || true)
                  [ -z "$hits" ] || { echo "$hits"; echo "FAIL: live secret-looking key"; exit 1; }
                  dbg=$(grep -rInE 'DEBUG[[:space:]]*=[[:space:]]*True' secure-starter || true)
                  [ -z "$dbg" ] || { echo "$dbg"; echo "FAIL: debug left enabled"; exit 1; }
                  echo "OK"
                '''
            }
        }

        // ---- [APP-REPO] GATE 5 · Dependencies & patches ---------------------
        // stage('Gate 5 · Dependencies & patches') {
        //   steps { sh 'trivy fs --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 .' }
        // }
        // ---- [APP-REPO] GATE 6 · Infrastructure-as-Code ---------------------
        // stage('Gate 6 · Infrastructure-as-Code') {
        //   steps { sh 'checkov -d . --compact ; tfsec .' }
        // }
        // ---- [APP-REPO] GATE 7 · Least privilege ----------------------------
        // stage('Gate 7 · Least privilege') {
        //   steps { sh 'bash security/check-least-privilege.sh' }
        // }

        // ---- PUBLISH: only after all gates pass -----------------------------
        stage('Publish site') {
            when { branch 'main' }
            steps {
                echo 'All gates passed — publishing report/ to the web root.'
                // Replace with your publish step (rsync/scp to the web server,
                // or let GitHub Pages serve report/ from main).
                sh 'echo "deploy report/ -> production web root"'
            }
        }
    }

    post {
        always  { archiveArtifacts artifacts: 'artex-scan.txt', allowEmptyArchive: true }
        failure { echo 'SECURITY GATE FAILED — fix the item named above before release.' }
        success { echo 'All security gates passed.' }
    }
}
