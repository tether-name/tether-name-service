#!/bin/bash
set -euo pipefail

# Production credentials are provided only by the main-branch GitHub Actions workflow.
gh workflow run server.yml --repo tether-name/tether-name-service --ref main
echo 'Deployment requested on main. Monitor GitHub Actions for completion.'
