#!/usr/bin/env python3
"""
Network Security Auditor
Audits network devices against security baselines and generates compliance reports.
"""

import paramiko
import yaml
import json
import os
from datetime import datetime
from typing import Dict, List
import sys

class NetworkAuditor:
    def __init__(self, inventory_path: str, baseline_dir: str, reports_dir: str):
        """Initialize the auditor with paths to configuration files."""
        self.inventory_path = inventory_path
        self.baseline_dir = baseline_dir
        self.reports_dir = reports_dir
        self.devices = []
        self.baselines = {}
        self.violations = []
        
        # Create reports directory if it doesn't exist
        os.makedirs(self.reports_dir, exist_ok=True)
    
    def load_inventory(self) -> bool:
        """Load device inventory from YAML file."""
        try:
            with open(self.inventory_path, 'r') as f:
                data = yaml.safe_load(f)
                self.devices = data.get('devices', [])
                print(f"✓ Loaded {len(self.devices)} devices from inventory")
                return True
        except FileNotFoundError:
            print(f"✗ Error: Inventory file not found: {self.inventory_path}")
            return False
        except yaml.YAMLError as e:
            print(f"✗ Error parsing inventory YAML: {e}")
            return False
    
    def load_baselines(self) -> bool:
        """Load baseline configuration files."""
        baseline_files = ['ssh_baseline.yaml', 'users_baseline.yaml', 'firewall_baseline.yaml']
        
        for filename in baseline_files:
            filepath = os.path.join(self.baseline_dir, filename)
            try:
                with open(filepath, 'r') as f:
                    baseline_name = filename.replace('_baseline.yaml', '')
                    self.baselines[baseline_name] = yaml.safe_load(f)
                    print(f"✓ Loaded {baseline_name} baseline")
            except FileNotFoundError:
                print(f"✗ Warning: Baseline file not found: {filepath}")
            except yaml.YAMLError as e:
                print(f"✗ Error parsing {filename}: {e}")
        
        return len(self.baselines) > 0
    
    def connect_ssh(self, device: Dict) -> paramiko.SSHClient:
        """Establish SSH connection to a device."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        try:
            client.connect(
                hostname=device['ip'],
                port=device.get('port', 22),
                username=device['username'],
                password=device.get('password'),
                timeout=10
            )
            return client
        except Exception as e:
            raise Exception(f"SSH connection failed: {e}")
    
    def extract_ssh_config(self, client: paramiko.SSHClient) -> Dict[str, str]:
        """Extract SSH configuration from remote device."""
        config = {}
        try:
            stdin, stdout, stderr = client.exec_command('cat /etc/ssh/sshd_config')
            output = stdout.read().decode('utf-8')
            
            for line in output.split('\n'):
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith('#'):
                    continue
                
                parts = line.split(None, 1)
                if len(parts) == 2:
                    key, value = parts
                    config[key] = value
            
            return config
        except Exception as e:
            print(f"  ✗ Error extracting SSH config: {e}")
            return {}
    
    def extract_users(self, client: paramiko.SSHClient) -> List[str]:
        """Extract user accounts from /etc/passwd."""
        try:
            stdin, stdout, stderr = client.exec_command('cat /etc/passwd')
            output = stdout.read().decode('utf-8')
            
            users = []
            for line in output.split('\n'):
                if line.strip():
                    # Extract username (first field)
                    username = line.split(':')[0]
                    users.append(username)
            
            return users
        except Exception as e:
            print(f"  ✗ Error extracting users: {e}")
            return []
    
    def extract_firewall_rules(self, client: paramiko.SSHClient) -> Dict[str, List]:
        """Extract firewall rules using ufw."""
        try:
            stdin, stdout, stderr = client.exec_command('sudo ufw status numbered')
            output = stdout.read().decode('utf-8')
            
            rules = []
            status = 'unknown'
            
            for line in output.split('\n'):
                line = line.strip()
                if line.startswith('Status:'):
                    status = line.split(':', 1)[1].strip().lower()
                elif line and not line.startswith('---') and not line.startswith('To'):
                    rules.append(line)
            
            return {'status': status, 'rules': rules}
        except Exception as e:
            print(f"  ✗ Error extracting firewall rules: {e}")
            return {'status': 'unknown', 'rules': []}
    
    def compare_ssh_config(self, device_name: str, actual_config: Dict[str, str]):
        """Compare SSH configuration against baseline."""
        if 'ssh' not in self.baselines:
            return
        
        baseline = self.baselines['ssh']
        compliance_rules = baseline.get('compliance_rules', [])
        
        for rule in compliance_rules:
            parameter = rule.get('parameter', '')
            expected_value = rule.get('expected', '')
            actual_value = actual_config.get(parameter, 'NOT_SET')
            severity = rule.get('severity', 'warning')
            rule_desc = rule.get('rule', parameter)
            
            if actual_value != expected_value:
                # Create remediation message
                remediation = f"Set {parameter} to '{expected_value}' in /etc/ssh/sshd_config"
                
                self.violations.append({
                    'device': device_name,
                    'category': 'SSH Configuration',
                    'severity': severity,
                    'setting': rule_desc,
                    'expected': expected_value,
                    'actual': actual_value,
                    'remediation': remediation
                })
    
    def compare_users(self, device_name: str, actual_users: List[str]):
        """Compare user accounts against baseline."""
        if 'users' not in self.baselines:
            return
        
        baseline = self.baselines['users']
        
        # Check for required users
        required_users = baseline.get('required_users', [])
        for user_rule in required_users:
            username = user_rule.get('username', '')
            if username not in actual_users:
                self.violations.append({
                    'device': device_name,
                    'category': 'User Accounts',
                    'severity': user_rule.get('severity', 'warning'),
                    'setting': user_rule.get('description', f'Required user: {username}'),
                    'expected': f'User "{username}" should exist',
                    'actual': 'User does not exist',
                    'remediation': f'Create user account: sudo useradd {username}'
                })
        
        # Check for prohibited users
        prohibited_users = baseline.get('prohibited_users', [])
        for user_rule in prohibited_users:
            username = user_rule.get('username', '')
            if username in actual_users:
                self.violations.append({
                    'device': device_name,
                    'category': 'User Accounts',
                    'severity': user_rule.get('severity', 'warning'),
                    'setting': user_rule.get('description', f'Prohibited user: {username}'),
                    'expected': f'User "{username}" should not exist',
                    'actual': 'User exists',
                    'remediation': f'Remove user account: sudo userdel {username}'
                })
    
    def compare_firewall_rules(self, device_name: str, firewall_data: Dict):
        """Compare firewall rules against baseline."""
        if 'firewall' not in self.baselines:
            return
        
        baseline = self.baselines['firewall']
        actual_rules = firewall_data.get('rules', [])
        status = firewall_data.get('status', 'unknown')
        
        # Check if firewall is active
        if status != 'active':
            self.violations.append({
                'device': device_name,
                'category': 'Firewall Rules',
                'severity': 'critical',
                'setting': 'Firewall Status',
                'expected': 'active',
                'actual': status,
                'remediation': 'Enable firewall: sudo ufw enable'
            })
        
        # Check for required rules
        required_rules = baseline.get('required_rules', [])
        for rule in required_rules:
            port = str(rule.get('port', ''))
            protocol = rule.get('protocol', 'tcp')
            description = rule.get('description', f'Port {port}/{protocol}')
            severity = rule.get('severity', 'warning')
            
            # Check if rule exists (look for port and protocol in rules)
            found = any(port in r and protocol in r.lower() for r in actual_rules)
            
            if not found:
                remediation = f"Allow port {port}: sudo ufw allow {port}/{protocol}"
                
                self.violations.append({
                    'device': device_name,
                    'category': 'Firewall Rules',
                    'severity': severity,
                    'setting': description,
                    'expected': f'Port {port}/{protocol} should be allowed',
                    'actual': 'Rule not found',
                    'remediation': remediation
                })
        
        # Check for blocked rules
        blocked_rules = baseline.get('blocked_rules', [])
        for rule in blocked_rules:
            port = str(rule.get('port', ''))
            protocol = rule.get('protocol', 'tcp')
            action = rule.get('action', 'DROP')
            description = rule.get('description', f'Port {port}/{protocol}')
            severity = rule.get('severity', 'warning')
            
            # Check if port is blocked (should have DENY or not appear as ALLOW)
            is_allowed = any(port in r and 'ALLOW' in r.upper() for r in actual_rules)
            
            if is_allowed:
                remediation = f"Block port {port}: sudo ufw deny {port}/{protocol}"
                
                self.violations.append({
                    'device': device_name,
                    'category': 'Firewall Rules',
                    'severity': severity,
                    'setting': description,
                    'expected': f'Port {port}/{protocol} should be blocked',
                    'actual': f'Port {port} is allowed',
                    'remediation': remediation
                })
    
    def calculate_security_score(self) -> int:
        """Calculate security score based on violations."""
        score = 100
        
        for violation in self.violations:
            if violation['severity'] == 'critical':
                score -= 15
            elif violation['severity'] == 'warning':
                score -= 5
        
        return max(0, score)  # Ensure score doesn't go below 0
    
    def audit_device(self, device: Dict):
        """Audit a single device."""
        device_name = device['hostname']
        print(f"\n{'='*60}")
        print(f"Auditing: {device_name} ({device['ip']})")
        print(f"{'='*60}")
        
        try:
            # Connect to device
            print("  → Connecting via SSH...")
            client = self.connect_ssh(device)
            print("  ✓ Connected successfully")
            
            # Extract configurations
            print("  → Extracting SSH configuration...")
            ssh_config = self.extract_ssh_config(client)
            print(f"  ✓ Extracted {len(ssh_config)} SSH settings")
            
            print("  → Extracting user accounts...")
            users = self.extract_users(client)
            print(f"  ✓ Found {len(users)} user accounts")
            
            print("  → Extracting firewall rules...")
            firewall_data = self.extract_firewall_rules(client)
            print(f"  ✓ Extracted firewall configuration")
            
            # Compare against baselines
            print("  → Comparing against baselines...")
            self.compare_ssh_config(device_name, ssh_config)
            self.compare_users(device_name, users)
            self.compare_firewall_rules(device_name, firewall_data)
            print("  ✓ Baseline comparison complete")
            
            client.close()
            
        except Exception as e:
            print(f"  ✗ Error auditing {device_name}: {e}")
    
    def generate_report(self):
        """Generate and display audit report."""
        print(f"\n{'='*60}")
        print("SECURITY AUDIT REPORT")
        print(f"{'='*60}")
        print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Devices Audited: {len(self.devices)}")
        print(f"Total Violations: {len(self.violations)}")
        
        # Calculate security score
        score = self.calculate_security_score()
        print(f"\n{'='*60}")
        print(f"SECURITY SCORE: {score}/100")
        print(f"{'='*60}")
        
        if score >= 90:
            print("Status: EXCELLENT ✓")
        elif score >= 75:
            print("Status: GOOD")
        elif score >= 50:
            print("Status: NEEDS IMPROVEMENT ⚠")
        else:
            print("Status: CRITICAL ✗")
        
        # Group violations by severity
        critical_violations = [v for v in self.violations if v['severity'] == 'critical']
        warning_violations = [v for v in self.violations if v['severity'] == 'warning']
        
        # Display critical violations
        if critical_violations:
            print(f"\n{'='*60}")
            print(f"CRITICAL VIOLATIONS ({len(critical_violations)})")
            print(f"{'='*60}")
            for i, v in enumerate(critical_violations, 1):
                print(f"\n{i}. {v['device']} - {v['category']}")
                print(f"   Setting: {v['setting']}")
                print(f"   Expected: {v['expected']}")
                print(f"   Actual: {v['actual']}")
                print(f"   Remediation: {v['remediation']}")
        
        # Display warning violations
        if warning_violations:
            print(f"\n{'='*60}")
            print(f"WARNINGS ({len(warning_violations)})")
            print(f"{'='*60}")
            for i, v in enumerate(warning_violations, 1):
                print(f"\n{i}. {v['device']} - {v['category']}")
                print(f"   Setting: {v['setting']}")
                print(f"   Expected: {v['expected']}")
                print(f"   Actual: {v['actual']}")
                print(f"   Remediation: {v['remediation']}")
        
        if not self.violations:
            print("\n✓ No violations found! All devices are compliant.")
        
        # Save JSON report
        self.save_json_report(score)
    
    def save_json_report(self, score: int):
        """Save detailed report to JSON file."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"audit_report_{timestamp}.json"
        filepath = os.path.join(self.reports_dir, filename)
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'security_score': score,
            'devices_audited': len(self.devices),
            'total_violations': len(self.violations),
            'critical_violations': len([v for v in self.violations if v['severity'] == 'critical']),
            'warning_violations': len([v for v in self.violations if v['severity'] == 'warning']),
            'violations': self.violations
        }
        
        try:
            with open(filepath, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\n{'='*60}")
            print(f"✓ Detailed report saved to: {filepath}")
            print(f"{'='*60}")
        except Exception as e:
            print(f"✗ Error saving report: {e}")
    
    def run(self):
        """Execute the full audit process."""
        print(f"\n{'='*60}")
        print("NETWORK SECURITY AUDITOR")
        print(f"{'='*60}\n")
        
        # Load configuration files
        if not self.load_inventory():
            print("✗ Failed to load inventory. Exiting.")
            return
        
        if not self.load_baselines():
            print("✗ Failed to load baselines. Exiting.")
            return
        
        # Audit each device
        for device in self.devices:
            self.audit_device(device)
        
        # Generate report
        self.generate_report()


def main():
    """Main entry point for the auditor script."""
    # Configure paths
    base_dir = os.path.expanduser('~/network-auditor')
    inventory_path = os.path.join(base_dir, 'device_inventory.yaml')
    baseline_dir = os.path.join(base_dir, 'baselines')
    reports_dir = os.path.join(base_dir, 'reports')
    
    # Create and run auditor
    auditor = NetworkAuditor(inventory_path, baseline_dir, reports_dir)
    auditor.run()


if __name__ == '__main__':
    main()
