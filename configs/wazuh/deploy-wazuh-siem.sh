#!/usr/bin/env bash
# Deploy Wazuh v4.11.2 Single-Node Docker Stack with IAM/PAM correlation rules
# and lean SIEM resource settings (vulnerability-detection disabled).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 1. Persistent OpenSearch virtual memory setting
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf >/dev/null
sudo sysctl -p /etc/sysctl.d/99-wazuh.conf

# 2. Deploy official wazuh-docker v4.11.2 single-node stack
if [ ! -d "${HOME}/wazuh-docker" ]; then
  git clone https://github.com/wazuh/wazuh-docker.git -b v4.11.2 "${HOME}/wazuh-docker"
fi

cd "${HOME}/wazuh-docker/single-node"
sudo docker compose -f generate-indexer-certs.yml run --rm generator
sudo docker compose up -d

# 3. Install custom IAM/PAM correlation rules & disable heavy CVE feed
sudo docker cp "${SCRIPT_DIR}/local_rules.xml" single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
sudo docker exec single-node-wazuh.manager-1 chown root:wazuh /var/ossec/etc/rules/local_rules.xml
sudo docker exec single-node-wazuh.manager-1 sed -i \
  '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' \
  /var/ossec/etc/ossec.conf
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart

# 4. Verify connected agents
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l
