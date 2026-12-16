#!/usr/bin/env python3

"""
OpenShift Vulnerability Scanner - Python Version
Query vulnerabilities affecting specific OpenShift versions using Red Hat Security API
"""

import argparse
import json
import os
import re
import sys
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from urllib.parse import quote

OCP_PRODUCT = "Red Hat OpenShift Container Platform"
CSAF_ADVISORY_BASE = "https://security.access.redhat.com/data/csaf/v2/advisories"
ERRATA_BASE = "https://access.redhat.com/errata"
CVE_PAGE_BASE = "https://access.redhat.com/security/cve"
BULLETIN_BASE = "https://access.redhat.com/security/vulnerabilities"

# When a CVE has no fix in the stream, the most actionable package state wins
FIX_STATE_PRIORITY = ['Affected', 'Fix deferred', 'Under investigation', 'Will not fix',
                      'Out of support scope', 'Not affected']
# Unfixed states that mean the stream ships the vulnerable code
UNFIXED_STATES = {'Affected', 'Fix deferred', 'Will not fix', 'Out of support scope'}
SEVERITIES = ['critical', 'important', 'moderate', 'low']  # most severe first
# version_status values (full release given, e.g. 4.21.17), most urgent first
VERSION_STATUS_ORDER = ['VULNERABLE', 'Vulnerable (no fix)', 'Unknown', 'Not vulnerable']


class FetchError(Exception):
    """Raised when the Red Hat API cannot be reached or returns invalid data"""


def generated_at() -> str:
    """Date and time of generation shown at the top of each report, local time with time zone"""
    return datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')


def advisory_url(advisory: str) -> str:
    """Errata page of an advisory (e.g. RHSA-2026:54206), '' if none"""
    return f"{ERRATA_BASE}/{advisory}" if advisory else ''


def vuln_link(vuln: Dict) -> str:
    """Where to read about a CVE's fix: the advisory (RHSA) when fixed; when not fixed, the security
    bulletin (RHSB) if Red Hat published one, else the Red Hat CVE page (status per product)"""
    status = vuln.get('fix_status', '')
    if status == 'Fixed':
        return advisory_url(vuln.get('fix_advisory', ''))
    if vuln.get('security_bulletin'):
        return f"{BULLETIN_BASE}/{vuln['security_bulletin']}"
    if status and status != 'Lookup failed' and vuln.get('CVE'):
        return f"{CVE_PAGE_BASE}/{vuln['CVE']}"
    return ''


class VulnerabilityScanner:
    """Vulnerability scanner using Red Hat Security API"""

    def __init__(self):
        self.api_base = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
        self.cve_detail_base = "https://access.redhat.com/hydra/rest/securitydata/cve"
        self.cve_cache = {}  # Cache CVE details to avoid duplicate API calls
        self.cve_not_found = set()  # CVE IDs the API has no record of (HTTP 404)
        self.release_cache = {}  # (advisory, stream) -> OCP release (e.g. 4.12.96) or None
        self.per_page = 1000
        self.hidden_fixed = 0  # full release: CVEs already fixed in it, left out of the report (--show-fixed)
        self.priority = []  # CVE IDs listed first in the report (--priority, --priority-file)
        self.priority_tags = {}  # CVE ID -> tag from the priority file (e.g. P1, P2)
        self.operators = []  # operator product names to report on, besides OpenShift itself (--operators)
        self.operator_vulns = []  # CVEs of those operators, one entry per CVE and operator (fetch_operator_vulns)
        self.priority_comments = {}  # priority CVE ID not in the report -> why (explain_priority_missing)

    def validate_version(self, version: str) -> bool:
        """Validate version format: stream (e.g. 4.21) or full release (e.g. 4.21.17)"""
        parts = version.split('.')
        if len(parts) not in (2, 3):
            return False
        return all(part.isdigit() for part in parts)

    def fetch_text(self, url: str, attempts: int = 3, connect_timeout: int = 10, max_time: int = 30,
                   byte_range: Optional[str] = None, follow_redirects: bool = False) -> str:
        """Fetch a URL with curl (urllib gets 403 errors), retrying on failure.
        Raises FetchError instead of returning empty data, so an API outage
        is never reported as "no vulnerabilities"."""
        cmd = ['curl', '-sS', '-f', '--connect-timeout', str(connect_timeout), '--max-time', str(max_time)]
        if byte_range:
            cmd += ['-r', byte_range]
        if follow_redirects:
            cmd += ['-L']
        error = ""
        for attempt in range(attempts):
            if attempt:
                time.sleep(2 ** (attempt - 1))
            try:
                result = subprocess.run(cmd + [url], capture_output=True, text=True, timeout=max_time + 5)
            except subprocess.TimeoutExpired:
                error = "timeout"
                continue
            if result.returncode == 0:
                return result.stdout
            error = result.stderr.strip()
            if 'error: 404' in error:  # not transient, don't retry
                break
        raise FetchError(f"{url}: {error}")

    def fetch_json(self, url: str, **kwargs):
        """Fetch and parse JSON (see fetch_text)"""
        text = self.fetch_text(url, **kwargs)
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise FetchError(f"{url}: invalid JSON response: {e}")

    def fetch_vulnerabilities(self, version: str) -> List[Dict]:
        """Fetch all vulnerabilities for a version from Red Hat API (all pages)"""
        print(f"[*] Fetching vulnerabilities for OpenShift {version}...", file=sys.stderr)
        return self._fetch_product(f"{OCP_PRODUCT} {version}")

    def _fetch_product(self, product: str) -> List[Dict]:
        """Every CVE Red Hat lists for a product name (all pages)"""
        product = quote(product, safe='')
        vulns = []
        page = 1
        while True:
            url = f"{self.api_base}?product={product}&per_page={self.per_page}&page={page}"
            data = self.fetch_json(url)
            if isinstance(data, dict):
                data = data.get('data', [])
            if not isinstance(data, list):
                raise FetchError(f"{url}: unexpected response type {type(data).__name__}")
            vulns.extend(data)
            if len(data) < self.per_page:
                return vulns
            page += 1

    def find_unfixed(self, version: str, exclude: set, keep) -> List[Dict]:
        """The product query for a stream (e.g. 4.12) only returns CVEs Red Hat has fixed in it.
        Unfixed CVEs are filed against the generic 'OCP <major>' product: fetch those, keep the ones
        with no fix in this stream and a status other than 'Not affected' (Affected, Fix deferred,
        Will not fix, ...). Note the generic status is not specific to the minor version."""
        major = version.split('.')[0]
        candidates = [v for v in self.fetch_vulnerabilities(major) if v.get('CVE') not in exclude and keep(v)]
        print(f"[*] Checking {len(candidates)} other OpenShift {major} CVEs for unfixed status "
              "(this can take a few minutes)...", file=sys.stderr)
        self.add_fix_info(candidates, version, workers=16)  # thousands of lookups: more parallel requests
        failed = sum(1 for v in candidates if v['fix_status'] == 'Lookup failed')
        if failed:
            print(f"[!] Warning: fix status lookup failed for {failed} CVEs; they are not listed", file=sys.stderr)
        return [v for v in candidates if v['fix_status'] not in ('Not affected', 'No fix listed', 'Lookup failed')]

    def sort_vulnerabilities(self, vulns: List[Dict]) -> List[Dict]:
        """Sort the priority CVEs (--priority) first, then by severity (most severe first), then,
        within a severity, by status in the release when one was given (most urgent first), then by
        CVSS score (highest first). Priority CVEs are ordered by tag first (P1, then P2, then untagged).
        Marks the priority CVEs with 'priority': True and their tag in 'priority_tag'"""
        priority = set(self.priority)
        for v in vulns:
            if v.get('CVE') in priority:
                v['priority'] = True
                if v['CVE'] in self.priority_tags:
                    v['priority_tag'] = self.priority_tags[v['CVE']]

        def key(v: Dict):
            severity = (v.get('severity') or '').lower()
            status = v.get('version_status')
            try:
                cvss = -float(v.get('cvss3_score') or 0)
            except ValueError:
                cvss = 0.0
            return (0 if v.get('priority') else 1,
                    self._tag_rank(v.get('priority_tag')),
                    SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES),
                    VERSION_STATUS_ORDER.index(status) if status in VERSION_STATUS_ORDER else 0,
                    cvss)
        return sorted(vulns, key=key)

    def severity_counts(self, vulns: List[Dict]) -> Dict[str, int]:
        """Number of CVEs per severity, most severe first (UNKNOWN only when some have none)"""
        counts = {s.upper(): 0 for s in SEVERITIES}
        for vuln in vulns:
            severity = (vuln.get('severity') or '').lower()
            label = severity.upper() if severity in SEVERITIES else 'UNKNOWN'
            counts[label] = counts.get(label, 0) + 1
        return counts

    def _severity_summary(self, vulns: List[Dict]) -> str:
        """One line like 'CRITICAL: 2, IMPORTANT: 40, MODERATE: 300, LOW: 169'"""
        return ", ".join(f"{s}: {n}" for s, n in self.severity_counts(vulns).items())

    @staticmethod
    def _tag_rank(tag: Optional[str]) -> int:
        """Sort rank of a priority tag: P1 before P2, untagged last"""
        return int(tag[1:]) if tag else 10 ** 6

    def read_priority_file(self, path: str) -> Tuple[List[str], Dict[str, str]]:
        """CVE IDs and their tag (P1, P2, ...) from a priority file ('-' for stdin), in order, without
        duplicates. Two layouts, which can be mixed:
          - CSV / one per line with the tag on the same line: CVE-2026-1234,P1
          - a line holding only a tag starts a section: P1, then the CVE IDs it applies to
        CVE IDs without a tag are kept, untagged."""
        try:
            if path == '-':
                text = sys.stdin.read()
            else:
                with open(path, encoding='utf-8', errors='replace') as f:
                    text = f.read()
        except OSError as e:
            raise FetchError(f"cannot read {path}: {e.strerror}")
        cves, tags, section = [], {}, None
        for line in text.splitlines():
            ids = [m.upper() for m in re.findall(r'CVE-\d{4}-\d{4,}', line, re.IGNORECASE)]
            line_tags = re.findall(r'(?<![\w-])P(\d+)(?![\w-])', line, re.IGNORECASE)
            if not ids:
                if line_tags:
                    section = f"P{int(line_tags[0])}"
                continue
            tag = f"P{int(line_tags[0])}" if line_tags else section
            for cve in ids:
                if cve not in cves:
                    cves.append(cve)
                    if tag:
                        tags[cve] = tag
        return cves, tags

    def priority_missing(self, vulns: List[Dict]) -> List[str]:
        """Priority CVEs that are not in the report"""
        listed = {v.get('CVE') for v in vulns}
        return [c for c in self.priority if c not in listed]

    def _missing_comment(self, cve_id: str, stream: str, severity_ok, include_unfixed: bool,
                         fixed_in_release: Optional[str], cve_file: Optional[Tuple[str, set]]) -> str:
        """Why a priority CVE is not in the report, from its Red Hat security data"""
        data = self.get_cve_details_cached(cve_id)
        if data is None:
            if cve_id in self.cve_not_found:
                return "no Red Hat record of this CVE"
            return "lookup failed: Red Hat API error, try again"
        ocp_releases = [r for r in data.get('affected_release') or [] if OCP_PRODUCT in (r.get('product_name') or '')]
        ocp_states = [p for p in data.get('package_state') or [] if OCP_PRODUCT in (p.get('product_name') or '')]
        if not ocp_releases and all(p.get('fix_state') == 'Not affected' for p in ocp_states):
            others = self._other_products(data)
            if others:
                return f"not in OpenShift core; affects {others}"
            if not data.get('affected_release') and not data.get('package_state'):
                return "not in OpenShift core; Red Hat lists no affected product"
            return "not affecting OpenShift"
        if cve_file and cve_id not in cve_file[1]:
            return f"not in {cve_file[0]}"
        info = self.get_fix_info(cve_id, stream)
        if info['fix_status'] in ('No fix listed', 'Not affected'):
            others = self._other_products(data)
            return f"not in OpenShift {stream}; affects {others}" if others else f"not affecting OpenShift {stream}"
        if info['fix_status'] == 'Lookup failed':
            return "lookup failed"
        severity = (data.get('threat_severity') or '').lower()
        if not severity_ok({'severity': severity}):
            return f"filtered out: severity {(severity or 'unknown').upper()}"
        if fixed_in_release:
            if info['fix_status'] != 'Fixed':
                return f"not fixed in OpenShift {stream} yet ({info['fix_status']})"
            return f"not fixed in {fixed_in_release} (fixed in {info['fixed_in'] or 'another release'})"
        if info['fix_status'] != 'Fixed' and not include_unfixed:
            return f"no fix in OpenShift {stream} yet ({info['fix_status']}): --include-unfixed to list it"
        return "left out by the filters (e.g. --advisory-prefix)"

    def _other_products(self, data: Dict, limit: int = 3) -> str:
        """Products other than OpenShift itself that a CVE affects (or affected, when fixed), without their
        version: the --operators ones first, then the OpenShift add-ons. '' if none"""
        names = [r.get('product_name') for r in data.get('affected_release') or []]
        names += [p.get('product_name') for p in data.get('package_state') or []
                  if p.get('fix_state') != 'Not affected']
        products = {}  # lower case -> name: Red Hat's capitalization varies
        for name in names:
            if name and OCP_PRODUCT not in name:
                name = re.sub(r'\s+v?\d+(\.\d+)*(?!\S).*$', '', name)
                products.setdefault(name.lower(), name)

        def rank(name: str) -> int:
            if any(op.lower() in name for op in self.operators):
                return 0
            return 1 if 'openshift' in name else 2
        ordered = [products[k] for k in sorted(products, key=lambda k: (rank(k), k))]
        more = len(ordered) - limit
        return ", ".join(ordered[:limit]) + (f" and {more} more" if more > 0 else "")

    def get_operator_fix_info(self, cve_id: str, operator: str) -> Dict:
        """Status of a CVE in an operator (product name, any version of it):
          fix_status   - Red Hat's state when a part of the operator has no fix, else 'Fixed'
          fixed_in     - operator versions with a fix (e.g. '1.1, 1.2')
          fix_advisories - advisories delivering those fixes"""
        data = self.get_cve_details_cached(cve_id)
        if data is None:
            return {'fix_status': 'Lookup failed', 'fixed_in': '', 'fix_advisories': []}

        def matches(entry: Dict) -> bool:
            return operator.lower() in (entry.get('product_name') or '').lower()
        releases = [r for r in data.get('affected_release') or [] if matches(r)]
        states = {p.get('fix_state') for p in data.get('package_state') or [] if matches(p)} - {None, 'Not affected'}
        status = next((s for s in FIX_STATE_PRIORITY if s in states), None) or (sorted(states)[0] if states else None)
        versions = {m.group(1) for m in (re.search(r'\s(\d+(?:\.\d+)*)(?!\S)', r['product_name']) for r in releases) if m}
        return {'fix_status': status or ('Fixed' if releases else 'Not affected'),
                'fixed_in': ', '.join(sorted(versions, key=self._version_key)),
                'fix_advisories': sorted({r['advisory'] for r in releases if r.get('advisory')}, key=self._advisory_key)}

    def fetch_operator_vulns(self, severity_ok, workers: int = 8):
        """Fill operator_vulns: the CVEs of each --operators product. Add-on operators are separate Red Hat
        products with their own versions, so the OpenShift queries never return their CVEs.
        CVEs not fixed first, then the fixed ones; by priority, severity and CVSS within each"""
        rows = []
        for operator in self.operators:
            print(f"[*] Fetching vulnerabilities for {operator}...", file=sys.stderr)
            found = self._fetch_product(operator)
            if not found:
                print(f"[!] Warning: the API returned no CVEs for '{operator}' - check the product name",
                      file=sys.stderr)
            vulns = [dict(v, operator=operator) for v in found if severity_ok(v)]
            with ThreadPoolExecutor(max_workers=workers) as pool:
                infos = list(pool.map(lambda v: self.get_operator_fix_info(v.get('CVE', ''), operator), vulns))
            for vuln, info in zip(vulns, infos):
                vuln.update(info)
            failed = sum(1 for v in vulns if v['fix_status'] == 'Lookup failed')
            if failed:
                print(f"[!] Warning: fix status lookup failed for {failed} CVEs of {operator}", file=sys.stderr)
            rows += [v for v in vulns if v['fix_status'] != 'Not affected']
        rows = self.sort_vulnerabilities(rows)
        self.operator_vulns = sorted(rows, key=lambda v: v['fix_status'] == 'Fixed')

    def _operator_summary(self) -> str:
        """Like 'External Secrets Operator: 27 not fixed, 12 fixed in a newer version; ...'"""
        parts = []
        for operator in self.operators:
            statuses = [v['fix_status'] for v in self.operator_vulns if v['operator'] == operator]
            fixed = statuses.count('Fixed')
            parts.append(f"{operator}: {len(statuses) - fixed} not fully fixed, {fixed} fixed" if statuses
                         else f"{operator}: none found")
        return "; ".join(parts)

    def format_operators(self, markdown: bool = False) -> str:
        """Section about the operator CVEs, added at the end of the table, stats and markdown reports"""
        if not self.operators:
            return ""
        title = f"Operator CVEs ({len(self.operator_vulns)})"
        note = ("Add-on operators have their own versions: compare the fixed versions below with the ones installed "
                "(oc get csv -A). A CVE not fully fixed can still have a fix in some versions.")
        if not markdown:
            lines = [f"── {title} ──", self._operator_summary(), note, ""]
            for v in self.operator_vulns:
                fixed = f" (fix in {v['fixed_in']})" if v['fixed_in'] else ""
                lines.append(f"{v['CVE']:<16} {(v.get('severity') or 'N/A').upper():<10} "
                             f"{v.get('cvss3_score') or 'N/A':<5} {(v.get('public_date') or 'N/A')[:10]:<11} "
                             f"{v['fix_status'] + fixed:<30} {v['operator']}  "
                             f"{(v.get('bugzilla_description') or '')[:60]}".rstrip())
            return "\n".join(lines) + "\n\n"

        def cell(text) -> str:
            return str(text or '').replace('|', '\\|').replace('\n', ' ').strip()
        lines = ["", f"## {title}", "", note.replace('oc get csv -A', '`oc get csv -A`'), ""]
        if not self.operator_vulns:
            return "\n".join(lines + [f"None found ({cell(self._operator_summary())})."]) + "\n"
        lines += ["| Tag | CVE | Severity | CVSS | Published | Operator | Status | Fixed In | Advisories | Description |",
                  "|" + "---|" * 10]
        for v in self.operator_vulns:
            tag = f"**{v['priority_tag']}**" if v.get('priority_tag') else ''
            advisories = ", ".join(f"[{a}]({advisory_url(a)})" for a in v['fix_advisories'])
            lines.append(f"| {tag} | [{v['CVE']}]({CVE_PAGE_BASE}/{v['CVE']}) | {(v.get('severity') or 'N/A').upper()} "
                         f"| {v.get('cvss3_score') or 'N/A'} | {(v.get('public_date') or 'N/A')[:10]} "
                         f"| {cell(v['operator'])} | {v['fix_status']} | {v['fixed_in']} | {advisories} "
                         f"| {cell(v.get('bugzilla_description'))} |")
        return "\n".join(lines) + "\n"

    def explain_priority_missing(self, vulns: List[Dict], stream: str, severity_ok, include_unfixed: bool = False,
                                 fixed_in_release: Optional[str] = None,
                                 cve_file: Optional[Tuple[str, set]] = None, workers: int = 8):
        """Fill priority_comments: for each priority CVE not in the report, why it is not
        (e.g. 'not affecting OpenShift'). cve_file: (file name, CVE IDs) with --cve-file"""
        missing = self.priority_missing(vulns)
        if not missing:
            return
        print(f"[*] Checking why {len(missing)} priority CVEs are not in the report...", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            comments = list(pool.map(lambda c: self._missing_comment(c, stream, severity_ok, include_unfixed,
                                                                     fixed_in_release, cve_file), missing))
        in_operators = {v.get('CVE') for v in self.operator_vulns}
        self.priority_comments = {c: comment + (" (listed under Operator CVEs)" if c in in_operators else "")
                                  for c, comment in zip(missing, comments)}

    def priority_missing_rows(self, vulns: List[Dict]) -> List[Dict]:
        """Priority CVEs not in the report as {cve, tag, comment}, by tag (P1 first), in file order within"""
        missing = self.priority_missing(vulns)
        order = {c: i for i, c in enumerate(missing)}
        rows = [{'cve': c, 'tag': self.priority_tags.get(c, ''),
                 'comment': self.priority_comments.get(c, 'not in this report')} for c in missing]
        return sorted(rows, key=lambda r: (self._tag_rank(r['tag'] or None), order[r['cve']]))

    def _priority_note(self, vulns: List[Dict]) -> List[str]:
        """Summary lines about the priority CVEs (none when --priority was not used)"""
        if not self.priority:
            return []
        found = [v for v in vulns if v.get('priority')]
        line = f"Priority CVEs: {len(found)} of {len(self.priority)} listed first"
        tag_counts = {}
        for v in found:
            if v.get('priority_tag'):
                tag_counts[v['priority_tag']] = tag_counts.get(v['priority_tag'], 0) + 1
        if tag_counts:
            line += " (" + ", ".join(f"{t}: {n}" for t, n in sorted(tag_counts.items(),
                                                                    key=lambda x: self._tag_rank(x[0]))) + ")"
        lines = [line]
        missing = self.priority_missing_rows(vulns)
        if missing:
            lines.append(f"Priority CVEs not in this report: {len(missing)}")
            lines.extend(f"  {r['tag']:<4}{r['cve']:<18}{r['comment']}" for r in missing)
        return lines

    def _section_title(self, vulns: List[Dict], index: int) -> Optional[str]:
        """'Priority CVEs (n)' before the first priority CVE, 'Other CVEs (n)' before the first other
        one, when the report has priority CVEs; None elsewhere"""
        found = sum(1 for v in vulns if v.get('priority'))
        if not found:
            return None
        if index == 0:
            return f"Priority CVEs ({found})"
        if index == found:
            return f"Other CVEs ({len(vulns) - found})"
        return None

    def get_cve_details_cached(self, cve_id: str) -> Optional[Dict]:
        """Fetch CVE details with caching to avoid duplicate API calls"""
        if cve_id not in self.cve_cache:
            try:
                data = self.fetch_json(
                    f"{self.cve_detail_base}/{cve_id}.json", attempts=2, connect_timeout=5, max_time=15)
                # The API returns some CVEs as JSON encoded twice (a string holding the JSON document)
                if isinstance(data, str):
                    data = json.loads(data)
                self.cve_cache[cve_id] = data if isinstance(data, dict) else None
            except (FetchError, json.JSONDecodeError) as e:
                if 'error: 404' in str(e):
                    self.cve_not_found.add(cve_id)
                self.cve_cache[cve_id] = None
        return self.cve_cache[cve_id]

    def _advisory_key(self, advisory: str):
        """Sort key for advisory IDs like RHSA-2026:54206 (year, number)"""
        try:
            year, number = advisory.split('-', 1)[1].split(':')
            return (int(year), int(number))
        except (IndexError, ValueError):
            return (9999, 0)

    def _version_key(self, version: str):
        """Sort key for dotted versions like 4.12.96"""
        return tuple(int(part) for part in version.split('.'))

    def _product_matches(self, product_name: str, version: str) -> bool:
        """True if the product is OCP <version> or a variant of it, e.g.
        'Ironic content for Red Hat OpenShift Container Platform 4.12' (but not 4.120)"""
        return re.search(rf'OpenShift Container Platform {re.escape(version)}(?![\d.])', product_name or '') is not None

    def resolve_release(self, advisory: str, stream: str) -> Optional[str]:
        """Map an advisory to the OCP z-stream release that shipped it (e.g. RHSA-2026:54206 -> 4.12.96),
        using the Red Hat CSAF advisory (first 8 KB only: the release is in the summary), falling back
        to the errata page for advisories missing from the CSAF feed (e.g. 4.12.0 GA).
        Returns None if neither names a release for this stream."""
        key = (advisory, stream)
        if key in self.release_cache:
            return self.release_cache[key]
        pattern = re.compile(rf'OpenShift Container Platform (?:release )?({re.escape(stream)}\.\d+)')
        release = None
        try:
            year = advisory.split('-', 1)[1].split(':')[0]
            name = advisory.lower().replace(':', '_')
            sources = [(f"{CSAF_ADVISORY_BASE}/{year}/{name}.json", '0-8191'),
                       (f"{ERRATA_BASE}/{advisory}", '0-65535')]
        except IndexError:
            sources = []
        for url, byte_range in sources:
            try:
                text = self.fetch_text(url, attempts=2, connect_timeout=5, max_time=15, byte_range=byte_range)
            except FetchError:
                continue
            match = pattern.search(text)
            if match:
                release = match.group(1)
                break
        self.release_cache[key] = release
        return release

    def get_fix_info(self, cve_id: str, version: str) -> Dict:
        """Fix information for one CVE in the target OCP stream:
          fix_status   - 'Fixed', or Red Hat's state when unfixed (Affected, Will not fix, ...),
                         'No fix listed' when Red Hat gives no status, 'Lookup failed' on API errors
          fixed_in     - earliest OCP release containing the fix (e.g. 4.12.96), '' if unknown
          fix_advisory - advisory delivering that fix
          fix_releases - every fix in the stream as {release, advisory} (a CVE can be fixed
                         component by component over several releases); release '' if unresolved"""
        cve_data = self.get_cve_details_cached(cve_id)
        if cve_data is None:
            return {'fix_status': 'Lookup failed', 'fixed_in': '', 'fix_advisory': '', 'fix_releases': []}

        advisories = sorted({
            r.get('advisory') for r in cve_data.get('affected_release') or []
            if self._product_matches(r.get('product_name'), version) and r.get('advisory')
        }, key=self._advisory_key)

        if advisories:
            releases = [(self.resolve_release(a, version), a) for a in advisories]
            resolved = [(rel, a) for rel, a in releases if rel]
            if resolved:
                fixed_in, advisory = min(resolved, key=lambda ra: self._version_key(ra[0]))
            else:
                fixed_in, advisory = '', advisories[0]
            fix_releases = [{'release': rel or '', 'advisory': a}
                            for rel, a in sorted(releases, key=lambda ra: self._version_key(ra[0] or '999'))]
            return {'fix_status': 'Fixed', 'fixed_in': fixed_in, 'fix_advisory': advisory,
                    'fix_releases': fix_releases}

        # Not fixed in this stream: use the package states for this stream or the generic "OCP 4" product
        major = version.split('.')[0]
        states = {
            p.get('fix_state') for p in cve_data.get('package_state') or []
            if self._product_matches(p.get('product_name'), version)
            or self._product_matches(p.get('product_name'), major)
        }
        status = next((s for s in FIX_STATE_PRIORITY if s in states), None)
        if status is None and states - {None}:
            status = sorted(states - {None})[0]
        return {'fix_status': status or 'No fix listed', 'fixed_in': '', 'fix_advisory': '', 'fix_releases': []}

    def add_fix_info(self, vulns: List[Dict], version: str, workers: int = 8):
        """Add fix_status / fixed_in / fix_advisory to each vulnerability (parallel lookups)"""
        if not vulns:
            return
        print(f"[*] Fetching fix status for {len(vulns)} CVEs...", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            infos = list(pool.map(lambda v: self.get_fix_info(v.get('CVE', ''), version), vulns))
        for vuln, info in zip(vulns, infos):
            vuln.update(info)

    def read_cve_file(self, path: str) -> List[str]:
        """CVE IDs from a text file ('-' for stdin), in order, without duplicates. Any layout works
        (one per line, comma-separated, mixed with other text): every CVE-YYYY-NNNN is picked up."""
        try:
            if path == '-':
                text = sys.stdin.read()
            else:
                with open(path, encoding='utf-8', errors='replace') as f:
                    text = f.read()
        except OSError as e:
            raise FetchError(f"cannot read {path}: {e.strerror}")
        return list(dict.fromkeys(m.upper() for m in re.findall(r'CVE-\d{4}-\d{4,}', text, re.IGNORECASE)))

    def lookup_cves(self, cve_ids: List[str], version: str, workers: int = 8) -> List[Dict]:
        """One entry per CVE (same fields as the version listing) with its fix info for the stream"""
        print(f"[*] Fetching fix status for {len(cve_ids)} CVEs in OpenShift {version}...", file=sys.stderr)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            infos = list(pool.map(lambda cve: self.get_fix_info(cve, version), cve_ids))
        vulns = []
        for cve_id, info in zip(cve_ids, infos):
            cve_data = self.cve_cache.get(cve_id) or {}
            vulns.append({
                'CVE': cve_id,
                'severity': (cve_data.get('threat_severity') or '').lower(),
                'public_date': cve_data.get('public_date', ''),
                'cvss3_score': (cve_data.get('cvss3') or {}).get('cvss3_base_score', ''),
                'cvss3_scoring_vector': (cve_data.get('cvss3') or {}).get('cvss3_scoring_vector', ''),
                'bugzilla_description': (cve_data.get('bugzilla') or {}).get('description', ''),
                **info,
                'fix_advisory_url': advisory_url(info['fix_advisory']),
            })
        self.add_links(vulns, workers)
        return vulns

    def add_links(self, vulns: List[Dict], workers: int = 8):
        """Set link on each vulnerability with fix info (see vuln_link), and security_bulletin on the
        unfixed ones Red Hat wrote a bulletin for (flagged csaw in the CVE details)"""
        unfixed = [v for v in vulns if v.get('fix_status') not in (None, 'Fixed', 'Lookup failed')
                   and (self.cve_cache.get(v.get('CVE')) or {}).get('csaw')]
        if unfixed:
            print(f"[*] Fetching security bulletins for {len(unfixed)} unfixed CVEs...", file=sys.stderr)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for vuln, bulletin in zip(unfixed, pool.map(lambda v: self.get_security_bulletin(v['CVE']), unfixed)):
                    vuln['security_bulletin'] = bulletin or ''
        for vuln in vulns:
            if 'fix_status' in vuln:
                vuln.setdefault('security_bulletin', '')
                vuln['link'] = vuln_link(vuln)

    def get_security_bulletin(self, cve_id: str) -> Optional[str]:
        """Red Hat security bulletin for a CVE (e.g. RHSB-2021-009), from its CVE page: the API
        only flags that one exists (csaw). None if not found"""
        try:
            page = self.fetch_text(f"{CVE_PAGE_BASE}/{cve_id}", attempts=2, connect_timeout=5, max_time=20,
                                   follow_redirects=True)
        except FetchError:
            return None
        match = re.search(r'RHSB-\d{4}-\d+', page)
        return match.group(0) if match else None

    def add_version_status(self, vulns: List[Dict], release: str):
        """For a full release (e.g. 4.21.17), set version_status on each vulnerability:
          'Not vulnerable'      - fixed in this release or an earlier one
          'VULNERABLE'          - fixed in a later release (fixed_in is the upgrade target)
          'Vulnerable (no fix)' - no fix in this stream (Affected, Fix deferred, Will not fix, ...)
          'Unknown'             - fixing release could not be determined, or status unclear"""
        release_key = self._version_key(release)
        for vuln in vulns:
            status = vuln.get('fix_status', '')
            fixed_in = vuln.get('fixed_in', '')
            if status == 'Fixed' and fixed_in:
                vulnerable = self._version_key(fixed_in) > release_key
                vuln['version_status'] = 'VULNERABLE' if vulnerable else 'Not vulnerable'
            elif status in UNFIXED_STATES:
                vuln['version_status'] = 'Vulnerable (no fix)'
            else:
                vuln['version_status'] = 'Unknown'

    def filter_fixed_in(self, vulns: List[Dict], release: str) -> List[Dict]:
        """Keep CVEs with a fix shipped in exactly this release (e.g. 4.21.17). fixed_in / fix_advisory
        are set to that release and its advisory; first_fixed_in keeps the earliest fix when it differs."""
        selected = []
        for vuln in vulns:
            matches = [f['advisory'] for f in vuln.get('fix_releases') or [] if f['release'] == release]
            if not matches:
                continue
            if vuln.get('fixed_in') and vuln['fixed_in'] != release:
                vuln['first_fixed_in'] = vuln['fixed_in']
            vuln['fixed_in'] = release
            vuln['fix_advisory'] = min(matches, key=self._advisory_key)
            selected.append(vuln)
        unresolved = sum(1 for v in vulns if any(not f['release'] for f in v.get('fix_releases') or []))
        if unresolved:
            print(f"[!] Note: {unresolved} CVEs have fix advisories whose release could not be determined; "
                  "they are not matched", file=sys.stderr)
        return selected

    def _version_summary(self, vulns: List[Dict]) -> List[str]:
        """Summary lines for version_status: counts and the minimum upgrade fixing all fixable CVEs"""
        counts = {'Not vulnerable': self.hidden_fixed} if self.hidden_fixed else {}
        for vuln in vulns:
            counts[vuln['version_status']] = counts.get(vuln['version_status'], 0) + 1
        def hidden_label(s: str) -> str:
            if s != 'Not vulnerable' or not self.hidden_fixed:
                return ""
            # priority CVEs already fixed are listed anyway
            return " (not listed)" if counts[s] == self.hidden_fixed else f" ({self.hidden_fixed} not listed)"
        lines = [", ".join(f"{s}: {counts[s]}{hidden_label(s)}" for s in VERSION_STATUS_ORDER if s in counts)]
        targets = [v['fixed_in'] for v in vulns if v['version_status'] == 'VULNERABLE']
        if targets:
            lines.append(f"Upgrade to {max(targets, key=self._version_key)} or later to get all available fixes")
        return lines

    def hide_fixed(self, vulns: List[Dict]) -> List[Dict]:
        """Full release: leave out the CVEs already fixed in it or earlier (counted in hidden_fixed),
        except the priority CVEs, always listed"""
        kept = [v for v in vulns if v.get('version_status') != 'Not vulnerable' or v.get('priority')]
        self.hidden_fixed = len(vulns) - len(kept)
        return kept

    def _hidden_note(self) -> List[str]:
        """Summary line about the CVEs hide_fixed left out"""
        if not self.hidden_fixed:
            return []
        return [f"Not listed: {self.hidden_fixed} CVEs already fixed in this release or an earlier one "
                "(--show-fixed to list them)"]

    def _fix_display(self, vuln: Dict) -> Tuple[str, str]:
        """(Fixed In / Status, Advisory) cells for the table: the security bulletin when not fixed"""
        status = vuln.get('fix_status', '')
        if status == 'Fixed':
            return (vuln.get('fixed_in') or 'Fixed (see adv.)', vuln.get('fix_advisory', ''))
        return (status, vuln.get('security_bulletin', ''))

    def format_table(self, vulns: List[Dict], version: str, title: Optional[str] = None,
                     fixed_in_release: Optional[str] = None) -> str:
        """Format as human-readable table with fix release / status for the target stream"""
        output = []
        output.append("")
        output.append("═" * 100)
        output.append(title or f"OpenShift {version} - Vulnerabilities Report")
        output.append(f"Generated on {generated_at()}")
        output.append("═" * 100)
        output.append("")

        if not vulns:
            output.append("No vulnerabilities found for the specified criteria.")
            output.extend(self._hidden_note())
            output.append("")
            return "\n".join(output)

        # Extra column when a full release (e.g. 4.21.17) was given
        with_release = any('version_status' in v for v in vulns)
        release_header = f"{'In ' + version:<20} " if with_release else ""
        # --fixed-in: when the CVE was first fixed in the stream (this release, or an earlier one)
        if fixed_in_release:
            release_header = f"{'First Fixed':<12} "

        output.append(f"By severity: {self._severity_summary(vulns)}  (total: {len(vulns)})")
        output.extend(self._priority_note(vulns))
        output.append("")
        output.append(f"{'CVE ID':<16} {'Severity':<10} {'CVSS':<5} {'Published':<11} {release_header}"
                      f"{'Fixed In / Status':<20} {'Advisory':<16} {'Link':<66} {'Description'}")
        output.append("-" * (232 if with_release else 224 if fixed_in_release else 211))

        # Rows
        for i, vuln in enumerate(vulns):
            section = self._section_title(vulns, i)
            if section:
                output.append(f"── {section} ──")
            cve = vuln.get('CVE', 'N/A')
            severity = (vuln.get('severity') or 'N/A').upper()
            cvss = vuln.get('cvss3_score') or 'N/A'
            date = (vuln.get('public_date') or 'N/A')[:10]  # Truncate to just date
            description = (vuln.get('bugzilla_description') or '')[:60]
            fixed_in, advisory = self._fix_display(vuln)
            release_cell = f"{vuln.get('version_status', ''):<20} " if with_release else ""
            if fixed_in_release:
                release_cell = f"{vuln.get('first_fixed_in') or fixed_in_release:<12} "

            output.append(f"{cve:<16} {severity:<10} {cvss:<5} {date:<11} {release_cell}{fixed_in:<20} {advisory:<16} "
                          f"{vuln.get('link', ''):<66} {description}".rstrip())

        output.append("")
        output.append(f"Total: {len(vulns)} vulnerabilities found")
        if any('fix_status' in v for v in vulns):
            counts = {}
            for vuln in vulns:
                counts[vuln['fix_status']] = counts.get(vuln['fix_status'], 0) + 1
            output.append("Fix status: " + ", ".join(f"{s}: {n}" for s, n in sorted(counts.items(), key=lambda x: -x[1])))
        if fixed_in_release:
            earlier = sum(1 for v in vulns if v.get('first_fixed_in'))
            output.append(f"First fixed in {fixed_in_release}: {len(vulns) - earlier}, "
                          f"fixed earlier with more components fixed in {fixed_in_release}: {earlier}")
        if with_release:
            summary = self._version_summary(vulns)
            output.append(f"In {version}: {summary[0]}")
            output.extend(summary[1:])
        output.extend(self._hidden_note())
        output.append("")

        return "\n".join(output)

    def format_cve_list_table(self, vulns: List[Dict], version: str, source: str) -> str:
        """Table for --cve-file: fixing release and advisory link of each listed CVE"""
        output = []
        output.append("")
        output.append("═" * 100)
        output.append(f"OpenShift {version} - Fix status of the CVEs in {source}")
        output.append(f"Generated on {generated_at()}")
        output.append("═" * 100)
        output.append("")

        if not vulns:
            output.append("No CVE IDs found in the file.")
            output.append("")
            return "\n".join(output)

        with_release = any('version_status' in v for v in vulns)
        release_header = f"{'In ' + version:<20} " if with_release else ""
        output.append(f"By severity: {self._severity_summary(vulns)}  (total: {len(vulns)})")
        output.extend(self._priority_note(vulns))
        output.append("")
        output.append(f"{'CVE ID':<16} {'Severity':<10} {'CVSS':<5} {'Published':<11} {release_header}"
                      f"{'Fixed In / Status':<20} {'Advisory':<16} {'Link'}")
        output.append("-" * (146 if with_release else 125))

        for i, vuln in enumerate(vulns):
            section = self._section_title(vulns, i)
            if section:
                output.append(f"── {section} ──")
            severity = (vuln.get('severity') or 'N/A').upper()
            cvss = vuln.get('cvss3_score') or 'N/A'
            published = (vuln.get('public_date') or 'N/A')[:10]
            fixed_in, advisory = self._fix_display(vuln)
            release_cell = f"{vuln.get('version_status', ''):<20} " if with_release else ""
            output.append(f"{vuln['CVE']:<16} {severity:<10} {cvss:<5} {published:<11} {release_cell}"
                          f"{fixed_in:<20} {advisory:<16} {vuln.get('link', '')}".rstrip())

        output.append("")
        output.append(f"Total: {len(vulns)} CVEs")
        counts = {}
        for vuln in vulns:
            counts[vuln['fix_status']] = counts.get(vuln['fix_status'], 0) + 1
        output.append("Fix status: " + ", ".join(f"{s}: {n}" for s, n in sorted(counts.items(), key=lambda x: -x[1])))
        if with_release:
            summary = self._version_summary(vulns)
            output.append(f"In {version}: {summary[0]}")
            output.extend(summary[1:])
        output.extend(self._hidden_note())
        output.append("")

        return "\n".join(output)

    def format_markdown(self, vulns: List[Dict], version: str, title: Optional[str] = None,
                        fixed_in_release: Optional[str] = None) -> str:
        """Format as a Markdown page (summary + table with links). No timestamp, so that a report
        kept in git only changes when the data does"""
        def cell(text) -> str:
            return str(text or '').replace('|', '\\|').replace('\n', ' ').strip()

        output = [f"# {title or f'OpenShift {version} - Vulnerabilities Report'}", ""]
        output.append(f"Generated on {generated_at()} by `get_vulnerabilities.py` from the Red Hat Security Data API.")
        output.append("")
        if not vulns:
            output.append("No vulnerabilities found for the specified criteria.")
            output.extend(f"\n{line}" for line in self._hidden_note())
            return "\n".join(output) + "\n"

        output.append("| Severity | CVEs |")
        output.append("|---|---:|")
        for severity, count in self.severity_counts(vulns).items():
            output.append(f"| {severity} | {count} |")
        output.append(f"| **Total** | **{len(vulns)}** |")
        output.append("")
        if any('fix_status' in v for v in vulns):
            counts = {}
            for vuln in vulns:
                counts[vuln['fix_status']] = counts.get(vuln['fix_status'], 0) + 1
            output.append("- **Fix status:** " + ", ".join(
                f"{s}: {n}" for s, n in sorted(counts.items(), key=lambda x: (-x[1], x[0]))))
        with_release = any('version_status' in v for v in vulns)
        if with_release:
            summary = self._version_summary(vulns)
            output.append(f"- **In {version}:** {summary[0]}")
            output.extend(f"- **{line}**" for line in summary[1:])
        output.extend(f"- {line}" for line in self._hidden_note())
        priority_lines = self._priority_note(vulns)
        if priority_lines:
            label, value = priority_lines[0].split(': ', 1)
            output.append(f"- **{label}:** {value}")
        missing_rows = self.priority_missing_rows(vulns) if self.priority else []
        if missing_rows:
            output.append(f"- **Priority CVEs not in this report:** {len(missing_rows)} (see the table below)")
        if self.operators:
            output.append(f"- **Operator CVEs (not counted above):** {cell(self._operator_summary())}")
        missing_section = ["", f"## Priority CVEs not in this report ({len(missing_rows)})", "",
                           "| Tag | CVE | Comment |", "|---|---|---|"] + [
            f"| {'**' + r['tag'] + '**' if r['tag'] else ''} | [{r['cve']}]({CVE_PAGE_BASE}/{r['cve']}) "
            f"| {cell(r['comment'])} |" for r in missing_rows] if missing_rows else []
        if fixed_in_release:
            earlier = sum(1 for v in vulns if v.get('first_fixed_in'))
            output.append(f"- **First fixed in {fixed_in_release}:** {len(vulns) - earlier}, "
                          f"fixed earlier with more components fixed in {fixed_in_release}: {earlier}")

        release_header = f"In {version} | " if with_release else "First Fixed | " if fixed_in_release else ""
        table_header = [f"| CVE | Severity | CVSS | Published | {release_header}Fixed In / Status | Advisory | Description |",
                        "|" + "---|" * (8 if release_header else 7)]
        # Tag column (P1, P2, ... from the priority file) in the priority CVEs table
        tagged = any(v.get('priority_tag') for v in vulns)
        # Priority CVEs not in the report: after the priority CVEs table, or first when none is listed
        if not any(v.get('priority') for v in vulns):
            output.extend(missing_section)
            if missing_section:
                output.extend(["", "## CVEs"])
            output.append("")
            output.extend(table_header)
        for i, vuln in enumerate(vulns):
            section = self._section_title(vulns, i)
            if section and not vuln.get('priority'):
                output.extend(missing_section)
            if section:  # one table per section
                header = (["| Tag " + table_header[0], "|---" + table_header[1]]
                          if tagged and vuln.get('priority') else table_header)
                output.extend(["", f"## {section}", ""] + header)
            tag_cell = ""
            if tagged and vuln.get('priority'):
                tag_cell = f"| **{vuln['priority_tag']}** " if vuln.get('priority_tag') else "| "
            cve = vuln.get('CVE', '')
            fixed_in, advisory = self._fix_display(vuln)
            link = vuln.get('link', '')
            release_cell = ""
            if with_release:
                status = vuln.get('version_status', '')
                release_cell = f"{'**' + status + '**' if status == 'VULNERABLE' else status} | "
            elif fixed_in_release:
                release_cell = f"{vuln.get('first_fixed_in') or fixed_in_release} | "
            output.append(
                f"{tag_cell}| [{cve}]({CVE_PAGE_BASE}/{cve}) | {(vuln.get('severity') or 'N/A').upper()} "
                f"| {vuln.get('cvss3_score') or 'N/A'} | {(vuln.get('public_date') or 'N/A')[:10]} | {release_cell}"
                f"{cell(fixed_in)} | {f'[{advisory}]({link})' if advisory and link else cell(advisory)} "
                f"| {cell(vuln.get('bugzilla_description'))} |")
        if vulns and all(v.get('priority') for v in vulns):
            output.extend(missing_section)
        return "\n".join(output) + "\n"

    def format_csv(self, vulns: List[Dict]) -> str:
        """Format as CSV"""
        import csv
        import io

        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=['CVE', 'severity', 'cvss3_score', 'public_date',
                                                    'version_status', 'fix_status',
                                                    'fixed_in', 'fix_advisory', 'fix_advisory_url',
                                                    'security_bulletin', 'link', 'first_fixed_in', 'bugzilla',
                                                    'description', 'advisories', 'priority'])
        writer.writeheader()

        for vuln in vulns:
            writer.writerow({
                'CVE': vuln.get('CVE', ''),
                'severity': (vuln.get('severity') or ''),
                'cvss3_score': vuln.get('cvss3_score') or '',
                'public_date': vuln.get('public_date', ''),
                'version_status': vuln.get('version_status', ''),
                'fix_status': vuln.get('fix_status', ''),
                'fixed_in': vuln.get('fixed_in', ''),
                'fix_advisory': vuln.get('fix_advisory', ''),
                'fix_advisory_url': advisory_url(vuln.get('fix_advisory', '')),
                'security_bulletin': vuln.get('security_bulletin', ''),
                'link': vuln_link(vuln) if 'fix_status' in vuln else '',
                'first_fixed_in': vuln.get('first_fixed_in', ''),
                'bugzilla': vuln.get('bugzilla', ''),
                'description': vuln.get('bugzilla_description', ''),
                'advisories': ';'.join(vuln.get('advisories') or []),
                'priority': (vuln.get('priority_tag') or 'yes') if vuln.get('priority') else ''
            })

        return output.getvalue()

    def format_json(self, vulns: List[Dict], version: str, fixed_in: Optional[str] = None) -> str:
        """Format as JSON"""
        data = {
            "generated": generated_at(),
            "version": version,
            "stream": '.'.join(version.split('.')[:2]),
            **({"fixed_in_release": fixed_in} if fixed_in else {}),
            "count": len(vulns),
            "by_severity": {s.lower(): n for s, n in self.severity_counts(vulns).items()},
            **({"priority_cves": self.priority,
                "priority_tags": self.priority_tags,
                "priority_not_in_report": self.priority_missing_rows(vulns)} if self.priority else {}),
            **({"not_listed_fixed": self.hidden_fixed} if self.hidden_fixed else {}),
            "vulnerabilities": vulns,
            **({"operators": self.operators,
                "operator_vulnerabilities": self.operator_vulns} if self.operators else {}),
            "source": "Red Hat Security Advisory API"
        }
        return json.dumps(data, indent=2)

    def format_stats(self, vulns: List[Dict], version: str, title: Optional[str] = None) -> str:
        """Generate statistics summary"""
        output = []
        output.append("")
        output.append("=" * 60)
        output.append(title or f"OpenShift {version} - Vulnerability Statistics")
        output.append(f"Generated on {generated_at()}")
        output.append("=" * 60)
        output.append("")
        output.append(f"Total Vulnerabilities: {len(vulns)}\n")

        if vulns:
            output.append("By Severity:")
            for severity, count in self.severity_counts(vulns).items():
                output.append(f"  {severity}: {count}")
            if self.priority:
                output.append("")
                output.extend(self._priority_note(vulns))

            if any('fix_status' in v for v in vulns):
                status_counts = {}
                for vuln in vulns:
                    status = vuln.get('fix_status', 'Unknown')
                    status_counts[status] = status_counts.get(status, 0) + 1
                output.append("")
                output.append("By Fix Status:")
                for status, count in sorted(status_counts.items(), key=lambda x: -x[1]):
                    output.append(f"  {status}: {count}")

            if any('version_status' in v for v in vulns):
                summary = self._version_summary(vulns)
                output.append("")
                output.append(f"In {version}:")
                output.extend(f"  {part}" for part in summary[0].split(", "))
                output.extend(summary[1:])
        output.extend(self._hidden_note())

        output.append("")
        return "\n".join(output)

    def fetch_cve_details(self, cve_id: str) -> Dict:
        """Fetch details for a specific CVE from Red Hat API"""
        print(f"[*] Fetching details for {cve_id}...", file=sys.stderr)
        url = f"{self.cve_detail_base}/{cve_id}.json"
        data = self.fetch_json(url)
        if isinstance(data, str):  # JSON encoded twice (see get_cve_details_cached)
            try:
                data = json.loads(data)
            except json.JSONDecodeError as e:
                raise FetchError(f"{url}: invalid JSON response: {e}")
        if not isinstance(data, dict):
            raise FetchError(f"{url}: unexpected response type {type(data).__name__}")
        return data

    def format_cve_details(self, cve_data: Dict) -> str:
        """Format CVE details showing fix status for OpenShift"""
        output = []
        output.append("")
        output.append("═" * 80)
        output.append(f"CVE Details: {cve_data.get('name', 'Unknown')}")
        output.append(f"Generated on {generated_at()}")
        output.append("═" * 80)
        output.append("")

        # Basic info
        output.append(f"Severity: {cve_data.get('threat_severity', 'Unknown')}")
        output.append(f"Published: {cve_data.get('public_date', 'Unknown')}")
        cvss3 = cve_data.get('cvss3') or {}
        if cvss3.get('cvss3_base_score'):
            output.append(f"CVSS3 Score: {cvss3.get('cvss3_base_score')}")
        if cvss3.get('cvss3_scoring_vector'):
            output.append(f"CVSS3 Vector: {cvss3.get('cvss3_scoring_vector')}")
        cve_id = cve_data.get('name', '')
        bulletin = self.get_security_bulletin(cve_id) if cve_data.get('csaw') and cve_id else None
        if bulletin:
            output.append(f"Security Bulletin: {bulletin}  {BULLETIN_BASE}/{bulletin}")
        if cve_id:
            output.append(f"Red Hat CVE page: {CVE_PAGE_BASE}/{cve_id}")
        output.append("")

        # Affected releases (fixed in): OCP streams resolved to their z-stream release
        affected_releases = cve_data.get('affected_release') or []
        stream_advisories = {}
        other_releases = []
        for release in affected_releases:
            product = release.get('product_name', '')
            match = re.search(r'OpenShift Container Platform (\d+\.\d+)(?![\d.])', product)
            if match and release.get('advisory'):
                stream_advisories.setdefault(match.group(1), set()).add(release['advisory'])
            elif 'OpenShift' in product:
                other_releases.append(release)

        if stream_advisories:
            pairs = [(s, a) for s, advs in stream_advisories.items() for a in advs]
            with ThreadPoolExecutor(max_workers=8) as pool:
                releases = dict(zip(pairs, pool.map(lambda sa: self.resolve_release(sa[1], sa[0]), pairs)))
            output.append("Fixed in OpenShift Container Platform:")
            output.append("-" * 80)
            output.append(f"  {'Stream':<8} {'Fixed In':<12} {'Advisory':<16} {'Link'}")
            for stream in sorted(stream_advisories, key=self._version_key):
                advisories = sorted(stream_advisories[stream], key=self._advisory_key)
                resolved = [(releases[(stream, a)], a) for a in advisories if releases[(stream, a)]]
                if resolved:
                    fixed_in, advisory = min(resolved, key=lambda ra: self._version_key(ra[0]))
                else:
                    fixed_in, advisory = '-', advisories[0]
                output.append(f"  {stream:<8} {fixed_in:<12} {advisory:<16} {advisory_url(advisory)}")
            output.append("")

        if other_releases:
            output.append("Fixed in other OpenShift products:")
            output.append("-" * 80)
            for release in other_releases:
                product = release.get('product_name', 'N/A')
                advisory = release.get('advisory', 'N/A')
                package = release.get('package', 'N/A')
                output.append(f"  Product: {product}")
                output.append(f"    Advisory: {advisory}  {advisory_url(advisory) if release.get('advisory') else ''}".rstrip())
                output.append(f"    Package: {package}")
                output.append("")

        # Not fixed status
        package_states = cve_data.get('package_state') or []
        ocp_states = [p for p in package_states if 'OpenShift' in p.get('product_name', '')]

        if ocp_states:
            output.append("Status by OpenShift version:")
            output.append("-" * 80)
            for state in ocp_states:
                product = state.get('product_name', 'N/A')
                fix_state = state.get('fix_state', 'Unknown')
                output.append(f"  {product}: {fix_state}")
            output.append("")

        # Description
        if cve_data.get('details'):
            output.append("Description:")
            output.append("-" * 80)
            for detail in cve_data.get('details', []):
                output.append(f"  {detail}")
            output.append("")

        return "\n".join(output)


def main():
    parser = argparse.ArgumentParser(
        description='OpenShift Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s 4.21                          # List all vulnerabilities
  %(prog)s 4.21.17                       # CVEs 4.21.17 is still exposed to (fixed later, or not fixed)
  %(prog)s 4.21.17 --skip-unfixed        # Same, without the CVEs not fixed yet (fast)
  %(prog)s 4.21.17 --show-fixed          # Same, plus the CVEs already fixed in 4.21.17 or earlier
  %(prog)s --fixed-in 4.21.17            # CVEs fixed by the 4.21.17 release
  %(prog)s 4.12 --severity critical      # List critical vulnerabilities only
  %(prog)s 4.12 --min-severity important # Critical and important vulnerabilities
  %(prog)s 4.12 --format csv             # Export as CSV
  %(prog)s 4.12 --format json            # Export as JSON
  %(prog)s 4.12 --format stats           # Show statistics
  %(prog)s 4.22.18 --format markdown -o reports/cve-4.22.18.md   # Markdown page (e.g. for a git-tracked report)
  %(prog)s 4.12 --format csv --no-fix    # Skip fix lookups (faster)
  %(prog)s 4.12 --include-unfixed        # Also list CVEs not fixed in 4.12 (slow)
  %(prog)s --cve CVE-2025-1234           # Show fix status for a specific CVE
  %(prog)s 4.22 --cve-file cves.txt      # CVSS, date, fixing release and RHSA (or RHSB) link of each CVE in the file
  %(prog)s 4.22.18 --cve-file cves.txt   # Same, plus: is each CVE fixed in 4.22.18?
  %(prog)s 4.22.18 --priority CVE-2026-98432,CVE-2026-19630   # These CVEs first, then the others
  %(prog)s 4.22.18 --priority-file watched.csv -f markdown    # Same, from a file with P1/P2 tags
  %(prog)s 4.22.18 --operators "External Secrets Operator for Red Hat OpenShift"   # Plus this operator's CVEs
        '''
    )

    parser.add_argument('version', nargs='?', default=None, help='OpenShift version: stream (e.g. 4.21) or full release (e.g. 4.21.17)')
    parser.add_argument(
        '--cve',
        help='Lookup details for a specific CVE (e.g., CVE-2025-1234)'
    )
    parser.add_argument(
        '--cve-file',
        metavar='FILE',
        help="Text file with a list of CVE IDs ('-' for stdin): for each one, its CVSS score, publication date, "
             "the release of the given version (4.22 or 4.22.18) that fixes it and the advisory (RHSA) link, "
             "or the security bulletin (RHSB) link when it is not fixed"
    )
    parser.add_argument(
        '--priority',
        metavar='CVES',
        action='append',
        help='CVE IDs to list first in the report, comma- or space-separated (e.g. CVE-2026-1234,CVE-2026-5678); '
             'can be repeated. They are always listed, even when already fixed in the given release'
    )
    parser.add_argument(
        '--priority-file',
        metavar='FILE',
        help="File with CVE IDs to list first ('-' for stdin). A tag (P1, P2, ...) can be given per CVE, "
             "either as a CSV 'cve,priority' (CVE-2026-1234,P1) or as a line 'P1' before its CVEs; "
             "P1 CVEs come before P2 and the markdown report shows the tag"
    )
    parser.add_argument(
        '--operators',
        metavar='NAMES',
        action='append',
        help="Also list the CVEs of these add-on operators, in their own section: Red Hat product names, "
             "comma-separated (e.g. 'External Secrets Operator for Red Hat OpenShift,cert-manager Operator for "
             "Red Hat OpenShift'); can be repeated. --severity and --min-severity apply. Not in the csv format"
    )
    parser.add_argument(
        '--format', '-f',
        choices=['table', 'csv', 'json', 'stats', 'markdown'],
        default='table',
        help='Output format (default: table)'
    )
    parser.add_argument(
        '--severity', '-s',
        choices=['critical', 'important', 'moderate', 'low'],
        help='Filter by severity level'
    )
    parser.add_argument(
        '--min-severity',
        choices=SEVERITIES,
        help='Keep this severity level and the more severe ones (e.g. important = critical + important)'
    )
    parser.add_argument(
        '--output', '-o',
        type=argparse.FileType('w'),
        default=sys.stdout,
        help='Output file (default: stdout)'
    )
    parser.add_argument(
        '--advisory-prefix',
        help='Comma-separated advisory prefixes to include (e.g., RHSA,RHBA)'
    )
    parser.add_argument(
        '--no-fix',
        action='store_true',
        help='Skip the per-CVE fix lookups (faster; fix columns stay empty)'
    )
    parser.add_argument(
        '--show-fixed',
        action='store_true',
        help='With a full release (e.g. 4.21.17): also list the CVEs already fixed in it or an earlier '
             'release (by default they are only counted)'
    )
    parser.add_argument(
        '--include-unfixed',
        action='store_true',
        help='Also list CVEs NOT fixed in this version (Affected, Fix deferred, Will not fix, ...). '
             'Checks the ~6500 OpenShift 4 CVEs, takes a few minutes. Default with a full release (e.g. 4.21.17)'
    )
    parser.add_argument(
        '--skip-unfixed',
        action='store_true',
        help='With a full release: do not look for the CVEs with no fix yet (fast, but only the CVEs '
             'fixed in a later release are listed)'
    )
    parser.add_argument(
        '--fixed-in',
        metavar='RELEASE',
        help='List only the CVEs fixed in this exact release (e.g. 4.21.17); the version argument can be omitted'
    )

    args = parser.parse_args()

    # --priority / --priority-file: CVE IDs listed first, in order, without duplicates
    priority, priority_tags = [], {}
    for value in args.priority or []:
        for item in re.split(r'[\s,;]+', value.strip()):
            if not item:
                continue
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', item, re.IGNORECASE):
                print(f"Error: invalid CVE ID '{item}' in --priority. Use format like CVE-2026-46300", file=sys.stderr)
                sys.exit(1)
            priority.append(item.upper())
    if args.priority_file:
        if args.priority_file == '-' and args.cve_file == '-':
            print("Error: --priority-file and --cve-file cannot both read stdin", file=sys.stderr)
            sys.exit(1)
        try:
            file_cves, priority_tags = VulnerabilityScanner().read_priority_file(args.priority_file)
            priority += file_cves
        except FetchError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        if not priority:
            print(f"[!] Warning: no CVE IDs found in {args.priority_file}", file=sys.stderr)
    priority = list(dict.fromkeys(priority))
    operators = list(dict.fromkeys(
        name.strip() for value in args.operators or [] for name in value.split(',') if name.strip()))
    if operators and (args.cve or args.cve_file or args.fixed_in or args.no_fix or args.format == 'csv'):
        parser.error("--operators cannot be combined with --cve, --cve-file, --fixed-in, --no-fix or --format csv")
    if args.severity and args.min_severity:
        parser.error("--severity and --min-severity are mutually exclusive")

    def severity_ok(v: Dict) -> bool:
        """--severity (exact level) / --min-severity (that level or more severe)"""
        severity = (v.get('severity') or '').lower()
        if args.severity:
            return severity == args.severity
        if args.min_severity:
            return severity in SEVERITIES[:SEVERITIES.index(args.min_severity) + 1]
        return True

    # Handle CVE detail lookup mode
    if args.cve:
        if priority:
            print("[!] Warning: --priority and --priority-file are ignored with --cve", file=sys.stderr)
        scanner = VulnerabilityScanner()
        try:
            cve_data = scanner.fetch_cve_details(args.cve)
        except FetchError as e:
            print(f"[!] Could not fetch CVE details: {e}", file=sys.stderr)
            sys.exit(1)
        args.output.write(scanner.format_cve_details(cve_data))
        print(f"[*] CVE lookup complete", file=sys.stderr)
        sys.exit(0)

    # --cve-file: fix info of a given list of CVEs instead of every CVE of the version
    if args.cve_file:
        if args.fixed_in or args.include_unfixed or args.no_fix or args.advisory_prefix:
            print("Error: --cve-file cannot be combined with --fixed-in, --include-unfixed, --no-fix "
                  "or --advisory-prefix", file=sys.stderr)
            sys.exit(1)
        scanner = VulnerabilityScanner()
        scanner.priority = priority
        scanner.priority_tags = priority_tags
        if not args.version or not scanner.validate_version(args.version):
            print("Error: --cve-file needs an OpenShift version like 4.21 or 4.21.17", file=sys.stderr)
            sys.exit(1)
        try:
            cve_ids = scanner.read_cve_file(args.cve_file)
        except FetchError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        if not cve_ids:
            print(f"[!] Warning: no CVE IDs found in {args.cve_file}", file=sys.stderr)

        stream = '.'.join(args.version.split('.')[:2])
        vulns = scanner.lookup_cves(cve_ids, stream)
        failed = [v['CVE'] for v in vulns if v['fix_status'] == 'Lookup failed']
        if failed:
            print(f"[!] Warning: lookup failed (unknown CVE or API error) for: {', '.join(failed)}", file=sys.stderr)
        vulns = [v for v in vulns if severity_ok(v)]
        if args.version != stream:
            scanner.add_version_status(vulns, args.version)
        vulns = scanner.sort_vulnerabilities(vulns)

        source = 'stdin' if args.cve_file == '-' else os.path.basename(args.cve_file)
        scanner.explain_priority_missing(vulns, stream, severity_ok, cve_file=(source, set(cve_ids)))
        if args.format == 'csv':
            output = scanner.format_csv(vulns)
        elif args.format == 'json':
            output = scanner.format_json(vulns, args.version) + "\n"
        elif args.format == 'stats':
            output = scanner.format_stats(vulns, args.version, title=f"OpenShift {args.version} - CVEs in {source}")
        elif args.format == 'markdown':
            output = scanner.format_markdown(vulns, args.version, title=f"OpenShift {args.version} - Fix status of the CVEs in {source}")
        else:  # table
            output = scanner.format_cve_list_table(vulns, args.version, source)
        args.output.write(output)
        sys.exit(0)

    # --fixed-in RELEASE: the release is also the version to query
    if args.fixed_in:
        if not re.fullmatch(r'\d+\.\d+\.\d+', args.fixed_in):
            print(f"Error: --fixed-in needs a full release like 4.21.17, got '{args.fixed_in}'", file=sys.stderr)
            sys.exit(1)
        if args.version and args.version != args.fixed_in:
            print(f"Error: version '{args.version}' and --fixed-in '{args.fixed_in}' differ", file=sys.stderr)
            sys.exit(1)
        if args.include_unfixed or args.no_fix:
            print("Error: --fixed-in cannot be combined with --include-unfixed or --no-fix", file=sys.stderr)
            sys.exit(1)
        args.version = args.fixed_in

    if args.include_unfixed and args.skip_unfixed:
        print("Error: --include-unfixed and --skip-unfixed are mutually exclusive", file=sys.stderr)
        sys.exit(1)

    # Handle version-based vulnerability listing mode
    if not args.version:
        parser.print_help()
        sys.exit(1)

    # Validate version
    scanner = VulnerabilityScanner()
    scanner.priority = priority
    scanner.priority_tags = priority_tags
    scanner.operators = operators
    if not scanner.validate_version(args.version):
        print(f"Error: Invalid version format '{args.version}'", file=sys.stderr)
        print("Use format like: 4.21 or 4.21.17", file=sys.stderr)
        sys.exit(1)

    # A full release (4.21.17) queries its stream (4.21), then checks each CVE against the release
    stream = '.'.join(args.version.split('.')[:2])
    release = args.version if args.version != stream else None
    if args.show_fixed and not release:
        print(f"[!] Warning: --show-fixed only applies to a full release like {stream}.17; "
              f"for the {stream} stream every CVE is listed anyway", file=sys.stderr)
    if release and args.no_fix:
        print(f"[!] Warning: --no-fix skips the fix lookups, so CVEs cannot be checked against {release}",
              file=sys.stderr)
    # A full release is also exposed to the CVEs with no fix yet: look for them unless told not to
    if release and not (args.fixed_in or args.no_fix or args.skip_unfixed or args.include_unfixed):
        args.include_unfixed = True
        print(f"[*] Also looking for CVEs with no fix yet that affect {release} "
              "(a few minutes; --skip-unfixed to skip)", file=sys.stderr)

    # Fetch vulnerabilities
    try:
        vulns = scanner.fetch_vulnerabilities(stream)
    except FetchError as e:
        print(f"[!] Failed to fetch vulnerabilities: {e}", file=sys.stderr)
        sys.exit(1)
    if not vulns:
        print(f"[!] Warning: the API returned no CVEs for OpenShift {stream} "
              "- check that this version exists", file=sys.stderr)

    # Filter by severity and advisory prefixes (e.g., RHSA,RHBA)
    prefixes = tuple(p.strip().upper() for p in (args.advisory_prefix or '').split(',') if p.strip())

    def keep(v: Dict) -> bool:
        if not severity_ok(v):
            return False
        return not prefixes or any(a.upper().startswith(prefixes) for a in (v.get('advisories') or []))

    known_cves = {v.get('CVE') for v in vulns}
    vulns = [v for v in vulns if keep(v)]

    # Fixed-in release / fix status per CVE for the requested stream
    with_fix = (args.format != 'stats' or args.include_unfixed or release) and not args.no_fix
    if with_fix:
        scanner.add_fix_info(vulns, stream)

    # Optionally add CVEs not fixed in this stream (Affected, Fix deferred, Will not fix, ...)
    if args.include_unfixed:
        try:
            vulns += scanner.find_unfixed(stream, known_cves, keep)
        except FetchError as e:
            print(f"[!] Failed to fetch unfixed vulnerabilities: {e}", file=sys.stderr)
            sys.exit(1)

    vulns = scanner.sort_vulnerabilities(vulns)

    # --fixed-in: only the CVEs fixed by that exact release
    if args.fixed_in:
        vulns = scanner.filter_fixed_in(vulns, release)

    # Full release given: is each CVE fixed in it? Severity first, most urgent first within a severity
    elif release and not args.no_fix:
        scanner.add_version_status(vulns, release)
        if not args.show_fixed:
            vulns = scanner.hide_fixed(vulns)
            if scanner.hidden_fixed:
                print(f"[*] {scanner.hidden_fixed} CVEs already fixed in {release} or earlier are not listed "
                      "(--show-fixed to list them)", file=sys.stderr)
        vulns = scanner.sort_vulnerabilities(vulns)

    # Link per CVE: advisory (RHSA) when fixed, security bulletin (RHSB) or CVE page when not
    if with_fix and args.format != 'stats':
        scanner.add_links(vulns)

    # --operators: CVEs of the add-on operators, in their own section
    try:
        scanner.fetch_operator_vulns(severity_ok)
    except FetchError as e:
        print(f"[!] Failed to fetch operator vulnerabilities: {e}", file=sys.stderr)
        sys.exit(1)

    # Priority CVEs not in the report: why (not affecting OpenShift, filtered out, ...)
    scanner.explain_priority_missing(vulns, stream, severity_ok, include_unfixed=args.include_unfixed,
                                     fixed_in_release=args.fixed_in)

    # Format output
    title = f"OpenShift {args.version} - CVEs fixed in this release" if args.fixed_in else None
    if args.format == 'csv':
        output = scanner.format_csv(vulns)
    elif args.format == 'json':
        output = scanner.format_json(vulns, args.version, fixed_in=args.fixed_in) + "\n"
    elif args.format == 'stats':
        output = scanner.format_stats(vulns, args.version, title=title)
    elif args.format == 'markdown':
        output = scanner.format_markdown(vulns, args.version, title=title, fixed_in_release=args.fixed_in)
    else:  # table
        output = scanner.format_table(vulns, args.version, title=title, fixed_in_release=args.fixed_in)
    if args.format not in ('csv', 'json'):
        output += scanner.format_operators(markdown=args.format == 'markdown')

    # Write output
    try:
        args.output.write(output)
        args.output.flush()
    except BrokenPipeError:  # e.g. piped into head: silence the final flush at exit
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)

    if args.format == 'table':
        print(f"[*] Report generation complete", file=sys.stderr)

    sys.exit(0)


if __name__ == '__main__':
    main()
