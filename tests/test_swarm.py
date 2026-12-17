"""Unit and integration tests for BugHunter Swarm Architecture."""

import asyncio
import time

import pytest

from bughunter.playbooks.engine import Playbook
from bughunter.swarm.agents.nuclei_author import NucleiAuthorSpecialist
from bughunter.swarm.blackboard import FindingType, Predicate, SwarmBlackboard, SwarmFinding
from bughunter.swarm.osint import ShodanClient
from bughunter.swarm.provenance import AgentKeyPair, canonicalize, verify_signature
from bughunter.swarm.safety import CleanupRegistry, MemoryGraftWatchdog, ScopeGuard
from bughunter.swarm.scheduler import SwarmCoordinator
from bughunter.swarm.tools import CrlfuzzAdapter, DalfoxAdapter, SlackAdapter, ToolResult


def test_provenance_signing_and_verification():
    keypair = AgentKeyPair.generate("recon-agent")
    data = {"target": "example.com", "ports": [80, 443]}
    canonical = canonicalize(data)

    sig = keypair.sign(canonical)
    pub_b64 = keypair.public_key_b64()

    assert verify_signature(canonical, sig, pub_b64) is True

    # Tampered data must fail verification
    tampered = canonicalize({"target": "malicious.com", "ports": [80, 443]})
    assert verify_signature(tampered, sig, pub_b64) is False


def test_scope_guard():
    guard = ScopeGuard(allowed_targets=["*.example.com", "192.168.1.0/24"], excluded_targets=["admin.example.com"])

    assert guard.is_in_scope("test.example.com") is True
    assert guard.is_in_scope("admin.example.com") is False
    assert guard.is_in_scope("192.168.1.50") is True
    assert guard.is_in_scope("10.0.0.1") is False

    # Shell metacharacter validation
    assert guard.sanitize_argument("192.168.1.50") == "192.168.1.50"
    with pytest.raises(ValueError):
        guard.sanitize_argument("192.168.1.50; rm -rf /")


def test_pheromone_decay_and_clamping():
    # Clamping test
    f = SwarmFinding(
        id="f1",
        campaign_id="c1",
        agent_name="recon",
        finding_type=FindingType.HTTP_ENDPOINT.value,
        target="http://example.com",
        title="HTTP Endpoint",
        pheromone_base=999.0,  # Must clamp to 1.0
        half_life_sec=100.0,
        created_at=time.time(),
    )
    assert f.pheromone_base == 1.0

    # Exponential decay test: after 100 seconds (1 half-life), pheromone should be 0.5
    now = f.created_at + 100.0
    p = f.current_pheromone(current_time=now)
    assert round(p, 4) == 0.5

    # After 200 seconds (2 half-lives), pheromone should be 0.25
    now2 = f.created_at + 200.0
    p2 = f.current_pheromone(current_time=now2)
    assert round(p2, 4) == 0.25


@pytest.mark.asyncio
async def test_blackboard_reactive_subscription():
    board = SwarmBlackboard(campaign_id="test-camp")
    pred = Predicate(finding_types={FindingType.PORT_OPEN.value}, min_pheromone=0.3)
    queue = await board.subscribe(pred)

    # Publish non-matching finding
    await board.write(
        SwarmFinding(
            id="f1",
            campaign_id="test-camp",
            agent_name="recon",
            finding_type=FindingType.SUBDOMAIN.value,
            target="example.com",
            title="Subdomain",
            pheromone_base=0.5,
        )
    )

    # Publish matching finding
    await board.write(
        SwarmFinding(
            id="f2",
            campaign_id="test-camp",
            agent_name="recon",
            finding_type=FindingType.PORT_OPEN.value,
            target="example.com",
            title="Port Open",
            pheromone_base=0.8,
        )
    )

    # Queue should receive only the matching finding
    received = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert received.id == "f2"
    assert received.finding_type == FindingType.PORT_OPEN.value


@pytest.mark.asyncio
async def test_cleanup_registry():
    cleanup = CleanupRegistry()
    cleaned = []

    cleanup.register("temp_token", lambda: cleaned.append("token"))
    cleanup.register("shell_session", lambda: cleaned.append("shell"))

    log = await cleanup.run_all()
    # Should execute in LIFO order
    assert cleaned == ["shell", "token"]
    assert len(log) == 2


def test_nuclei_author_template_generation():
    author = NucleiAuthorSpecialist(drafts_dir="tests/.test_drafts")
    finding = SwarmFinding(
        id="f-test",
        campaign_id="c-test",
        agent_name="exploit",
        finding_type=FindingType.EXPLOIT_RESULT.value,
        target="http://example.com/api",
        title="Reflected XSS in search",
        data={"severity": "HIGH"},
    )

    yaml_str = author.generate_template_yaml(finding)
    assert "id: bughunter-reflected-xss-in-search" in yaml_str
    assert "severity: high" in yaml_str
    assert "http:" in yaml_str


def test_playbook_loading():
    pb = Playbook.load_from_file("bughunter/playbooks/bug-bounty.yaml")
    assert pb.name == "bug-bounty"
    assert len(pb.phases) == 4
    assert pb.target_type == "domain"


@pytest.mark.asyncio
async def test_swarm_coordinator_short_run():
    coordinator = SwarmCoordinator(
        campaign_id="unit-test-camp",
        target="127.0.0.1",
        scope=["127.0.0.1"],
        max_duration_seconds=2.0,
    )

    events = []
    def on_event(name, data):
        events.append(name)

    report = await coordinator.run(on_event=on_event)
    assert "BugHunter Swarm Security Assessment Report" in report
    assert len(coordinator.blackboard.findings) > 0
    assert "swarm_started" in events



def test_swarm_web_endpoints():
    from fastapi.testclient import TestClient

    from bughunter.web.app import create_app

    app = create_app()
    client = TestClient(app)

    # Status
    res = client.get('/api/swarm/status')
    assert res.status_code == 200
    assert res.json()['engine'] == 'stigmergic_swarm'

    # Playbooks
    res = client.get('/api/playbooks')
    assert res.status_code == 200
    assert len(res.json()) >= 5

    res = client.get('/api/playbooks/bug-bounty')
    assert res.status_code == 200
    assert res.json()['name'] == 'bug-bounty'

    # OSINT Search
    res = client.post('/api/osint/search', json={'target': 'example.com'})
    assert res.status_code == 200
    assert 'results' in res.json()


def test_scope_guard_normalizes_urls_and_ports():
    guard = ScopeGuard(
        allowed_targets=["example.com", "*.corp.local", "192.168.1.0/24"],
        excluded_targets=["admin.corp.local"],
    )
    assert guard.is_in_scope("http://example.com:80/api/v1") is True
    assert guard.is_in_scope("https://api.corp.local:8443/v2") is True
    assert guard.is_in_scope("https://admin.corp.local/login") is False
    assert guard.is_in_scope("http://192.168.1.50:8080/admin") is True
    assert guard.is_in_scope("http://evil.com/example.com") is False


def test_memory_graft_watchdog_per_agent_and_role_resolution():
    wd = MemoryGraftWatchdog(max_writes_per_sec=2, max_repeat_fingerprints=10)

    # Burst limit is tracked per agent, not globally
    assert wd.check_write("recon-1", "SUBDOMAIN", "fp1")[0] is True
    assert wd.check_write("recon-1", "SUBDOMAIN", "fp2")[0] is True
    assert wd.check_write("recon-1", "SUBDOMAIN", "fp3")[0] is False
    assert wd.check_write("recon-2", "SUBDOMAIN", "fp4")[0] is True

    # Role normalization maps nuclei-author-specialist -> nuclei_author
    allowed, reason = wd.check_write("nuclei-author-specialist", "FINAL_REPORT", "fp5")
    assert allowed is False
    assert "nuclei_author" in reason
    assert wd.check_write("nuclei-author-specialist", "NUCLEI_TEMPLATE_DRAFT", "fp6")[0] is True


def test_provenance_canonicalize_excludes_current_pheromone():
    keypair = AgentKeyPair.generate("recon-specialist")
    finding = SwarmFinding(
        id="f1",
        campaign_id="c1",
        agent_name="recon-specialist",
        finding_type=FindingType.HTTP_ENDPOINT.value,
        target="https://example.com",
        title="Endpoint",
        pheromone_base=0.8,
        half_life_sec=10.0,
        created_at=time.time() - 5.0,
        public_key=keypair.public_key_b64(),
    )
    d1 = finding.to_dict()
    sig = keypair.sign(canonicalize(d1))
    d2 = dict(d1)
    d2["current_pheromone"] = 0.1234
    assert verify_signature(canonicalize(d2), sig, finding.public_key) is True


@pytest.mark.asyncio
async def test_swarm_coordinator_subscribes_before_seed_and_converges(monkeypatch):
    coordinator = SwarmCoordinator(
        campaign_id="race-test",
        target="example.com",
        scope=["example.com"],
        max_duration_seconds=3.0,
    )

    async def fake_nmap_scan(target, ports="80", fast=True):
        return ToolResult(
            tool_name="nmap",
            target=target,
            command="nmap",
            status_code=0,
            stdout="80/tcp open http",
            stderr="",
            findings=[{"port": "80/tcp", "service": "http"}],
        )

    monkeypatch.setattr(coordinator.recon.nmap, "scan", fake_nmap_scan)
    monkeypatch.setattr(
        coordinator.exploit.crlfuzz,
        "scan_crlf",
        lambda url: asyncio.sleep(0, result=ToolResult("crlfuzz", url, "crlfuzz", 0, "", "")),
    )
    monkeypatch.setattr(
        coordinator.exploit.dalfox,
        "scan_xss",
        lambda url: asyncio.sleep(0, result=ToolResult("dalfox", url, "dalfox", 0, "", "")),
    )

    await coordinator.run()
    assert coordinator.recon.processed_count >= 1
    assert coordinator.recon.emitted_count >= 1


@pytest.mark.asyncio
async def test_swarm_tools_adapters_parse_findings_and_slack_imports_httpx(monkeypatch):
    dalfox = DalfoxAdapter()

    async def fake_dalfox_exec(args, target):
        return ToolResult(
            tool_name="dalfox",
            target=target,
            command="dalfox",
            status_code=0,
            stdout='{"type":"Verified","param":"q"}\n',
            stderr="",
        )

    monkeypatch.setattr(dalfox, "execute_command", fake_dalfox_exec)
    xss_res = await dalfox.scan_xss("https://example.com/?q=1")
    assert len(xss_res.findings) == 1
    assert xss_res.findings[0]["param"] == "q"

    crlf = CrlfuzzAdapter()

    async def fake_crlf_exec(args, target):
        return ToolResult(
            tool_name="crlfuzz",
            target=target,
            command="crlfuzz",
            status_code=0,
            stdout="https://example.com/%0d%0aSet-Cookie:a=b\n",
            stderr="",
        )

    monkeypatch.setattr(crlf, "execute_command", fake_crlf_exec)
    crlf_res = await crlf.scan_crlf("https://example.com")
    assert len(crlf_res.findings) == 1
    assert crlf_res.findings[0]["type"] == "crlf"

    slack = SlackAdapter(webhook_url="")
    assert await slack.post_finding("XSS", "HIGH", "https://example.com") is False


def test_shodan_client_accepts_shodan_key_fallback(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.setenv("SHODAN_KEY", "shodan-fallback-key")
    client = ShodanClient()
    assert client.is_available() is True
    assert client.api_key == "shodan-fallback-key"
