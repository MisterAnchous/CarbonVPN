"""Capture the built WebView UI in fresh Chromium contexts with a synthetic IPC host."""
import argparse
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SHOTS = ROOT / "docs/screenshots"
WEB = ROOT / "src/CarbonVPN.App/wwwroot"
URL = "https://showcase.test/"
FILES = {URL: WEB / "index.html"}
FILES.update({URL + "assets/" + p.name: p for p in (WEB / "assets").glob("*") if p.is_file()})

HOST = r"""
(() => {
  const language = navigator.language;
  const local = (en, ru, zh) => ({en, ru, 'zh-CN': zh})[language];
  const servers = [
    ['NL', 'Amsterdam', 24, 'vless', 'TCP', 'REALITY'],
    ['FI', 'Helsinki', 32, 'hysteria2', 'UDP', 'TLS'],
    ['DE', 'Frankfurt', 38, 'trojan', 'WS', 'TLS'],
    ['SE', 'Stockholm', 45, 'anytls', 'TCP', 'TLS'],
    ['FR', 'Paris', 52, 'vless', 'gRPC', 'TLS'],
  ].map(([countryCode, name, pingMs, protocol, transport, security], subscriptionIndex) => ({
    name, countryCode, countryNameRu: new Intl.DisplayNames(['ru'], {type: 'region'}).of(countryCode),
    pingMs, protocol, transport, security, port: 443, subscriptionIndex, sourceFormat: 'YAML',
  }));
  const countries = servers.map(s => ({
    ...s, nodeCount: 1, lteNodeCount: 0, bestPingMs: s.pingMs, recommendedServer: s.name,
  }));
  const tunnels = [
    ['code', local('Development', 'Разработка', '开发工具'), 'PinnedServer', 'Helsinki', 'Atelier', 'build'],
    ['message', local('Team chat', 'Рабочий чат', '团队聊天'), 'CountryAuto', 'DE', 'Ripple', 'chat'],
    ['zap', local('Local network', 'Локальная сеть', '局域网'), 'Direct', '', 'Dock', 'office'],
  ].map(([icon, name, routeMode, targetKey, app, host], i) => ({
    id: icon, icon, name, routeMode, targetKey, enabled: true, isFavorite: i === 0,
    alwaysOn: i === 0, killSwitch: i === 0, processes: [app + '.exe'],
    domains: [host + '.example'], ipCidrs: i === 2 ? ['192.0.2.0/24'] : [], isBuiltInPreset: false,
  }));
  const flows = [
    ['Vista', 'video', null, 5, 3280], ['Lumen', 'read', null, 3, 1820],
    ['Atelier', 'build', 0, 4, 984], ['Ripple', 'chat', 1, 2, 520],
    ['Dock', 'office', 2, 1, 216], ['Lumen', 'images', null, 2, 128],
  ].map(([app, sub, index, connectionCount, speed], i) => {
    const rule = tunnels[index];
    const host = sub + '.example';
    const currentChain = rule ? 'TUNNEL_' + rule.id + ' -> ' + ['Helsinki','Frankfurt','DIRECT'][index]
                              : 'MAIN-VPN -> Amsterdam';
    return {
      key: host, processName: app + '.exe', processPath: '', host, currentChain, connectionCount,
      destinationIp: (index === 2 ? '192.0.2.' : '203.0.113.') + (12+i),
      matchedRule: rule ? 'Process: ' + app + '.exe' : 'Match', matchedTunnelId: rule?.id || '',
      downloadSpeedBps: speed*1000, downloadBytes: speed*78000, uploadBytes: (i+1)*931000,
    };
  });
  const tunnelStatuses = Object.fromEntries(tunnels.map(({id}, i) => [id, {
    tunnelId: id, effectiveTarget: ['Helsinki','Frankfurt','DIRECT'][i],
    pingMs: [32,38,null][i], isBlockedKillSwitch: false,
    activeConnectionsCount: flows.reduce((n,f) => n + (f.matchedTunnelId === id ? f.connectionCount : 0), 0),
  }]));
  const now = Date.now();
  const state = {
    language, servers, countries, tunnels, tunnelStatuses, coreRunning: true, mainVpnEnabled: true,
    connectionMode: 'Tun', activeConnectionMode: 'Tun', serviceModeAvailable: true, isElevated: false,
    connectedSinceUtc: new Date(now - 5026000).toISOString(), mainConfirmed: true,
    mainSelectionMode: 'CountryAuto', mainCountryCode: 'NL', activeMainNode: 'Amsterdam',
    favoriteServers: ['Amsterdam'], autostartEnabled: true, startMinimizedToTray: true, autoPingEnabled: true,
    networkAdapters: [], configWarnings: [], foreignVpn: {hasConflict:false}, guardEnabled: false,
    speedLimits: [{process:'chrome.exe', download:60, upload:0}],
    guardState: 'off', ruDirect: {enabled:false}, adBlock: {enabled:false, applied:false},
    subscription: {
      title: local('Demo', 'Демо', '演示'), hasSourceUrl: true, maskedSourceUrl: '',
      uploadBytes: 2400000000, downloadBytes: 16800000000, totalBytes: 100000000000,
      nodeCount: servers.length, updatedAt: new Date(now-300000).toISOString(), announceText: '', expireUnix: 0,
    },
    totalDownloadBytes: 2940000000, totalUploadBytes: 424000000,
    downloadSpeedBps: 7040000, uploadSpeedBps: 920000,
  };
  const setup = window.firstLaunch;
  const empty = {...state, firstRun:true, customDataFolder:window.customDataFolder, coreRunning:false, activeConnectionMode:null,
    serviceModeAvailable: !window.portable, connectedSinceUtc:null, mainConfirmed:false, activeMainNode:null,
    servers:[], countries:[], subscriptions:[], tunnels:[], tunnelStatuses:{}, favoriteServers:[],
    subscription:{...state.subscription, hasSourceUrl:false, nodeCount:0, title:'', updatedAt:null}};
  if (setup) Object.assign(state, {coreRunning:false, activeConnectionMode:null,
    serviceModeAvailable: !window.portable, connectedSinceUtc:null, mainConfirmed:false, activeMainNode:null});
  const preview = {token:'source', description:'https://demo.example/••••', scheme:'https', isLocal:false};
  const diagnostics = {schema:1, version:'2.0.0.0', windowsBuild:26100, mode:'tun', serviceAvailable:true,
    elevated:false, running:true, proxyApplied:false, mainEnabled:true, mainConfirmed:true, blocked:false,
    direct:false, guardEnabled:false, guard:'off', fakeIp:false, ipv6:false, profiles:1, servers:5,
    tunnels:3, hasError:false};
  window.calls = [];
  let listener;
  const emit = data => listener({data});
  const replies = {
    inspectSource:preview, scanQr:preview, importConfigFile:{...preview,scheme:'file',isLocal:true,description:'YAML · 5'},
    reviewImport:{token:'review', count:5, skipped:1}, acceptImport:state, forgetQr:true, dismissWelcome:true,
    selectMainCountry:state, startCore:state, setConnectionMode:state, verifyFirstConnection:false,
    previewDiagnostics:JSON.stringify(diagnostics,null,2), saveDiagnostics:true,
    getState: setup ? empty : state, getUiPreferences: {language, accent: 'carbon', systemAllowed: false, visible: true},
    getPingRunStatus: null, getPendingDeepLink: null, uiReady: {ok:true}, canUndoBackup: false,
  };
  window.chrome ??= {};
  window.chrome.webview = {
    addEventListener(_, fn) { listener = fn; },
    postMessage(message) {
      const {id, action, payload} = JSON.parse(message);
      window.calls.push(action);
      if (action === 'setConnectionMode') state.connectionMode = payload.mode;
      if (action === 'selectMainCountry') state.mainPinnedServer = payload.pinnedServer;
      if (action === 'startCore') Object.assign(state, {coreRunning:true, activeConnectionMode:state.connectionMode,
        mainConfirmed:true, systemProxyActive:window.portable, activeMainNode:state.mainPinnedServer});
      if (action === 'verifyFirstConnection') replies.verifyFirstConnection = !!window.allowProbe;
      if (action === 'saveDiagnostics' && Object.keys(payload ?? {}).length) throw Error('unexpected report payload');
      if (!(action in replies)) throw Error('Unexpected request: ' + action);
      emit({type:'response', id, ok:true, data:replies[action]});
      if (action === 'uiReady' && setup) window.ready = true;
      if (action === 'uiReady' && !setup) {
        emit({type:'event', event:'radar', data:flows});
        const samples = [4,6,6,5,8,12,10,7,6,7,8,11,16,14,9,7,6,4,7,10,9,8,9,13,16,12,8,7,8,9,11];
        samples.forEach((v,i) => emit({type:'event', event:'telemetry', data:{
          sampledAt: now - (30-i)*2000, downloadSpeedBps: v*640000,
          uploadSpeedBps: samples[(i+9)%31]*115000,
        }}));
        window.ready = true;
      }
    },
  };
})();
"""


def capture(browser, language):
    directory = SHOTS / language
    directory.mkdir(parents=True, exist_ok=True)
    context = browser.new_context(locale=language, viewport={"width": 1180, "height": 828},
                                  timezone_id="UTC", device_scale_factor=1.5, service_workers="block")
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("requestfailed", lambda req: errors.append(req.url))
    page.route("**/*", lambda route: route.fulfill(path=FILES[route.request.url])
               if route.request.url in FILES else route.abort())
    page.clock.set_fixed_time("2026-06-15T10:24:00Z")
    page.add_init_script(HOST)
    page.set_default_timeout(5000)
    page.goto(URL)
    page.wait_for_function("() => window.ready === true")
    for nav, name in [("dashboard", "home"), ("tunnels", "tunnels"), ("radar", "monitor"), ("settings", "settings")]:
        if nav != "dashboard":
            page.locator(f'[data-nav="{nav}"]').click()
        if nav == "radar":
            page.locator(".radar-grid button[aria-expanded]").first.click()
            page.locator(".menu-surface").wait_for()
        page.mouse.move(0, 0)
        page.evaluate("document.fonts.ready")
        page.wait_for_timeout(450)
        if errors:
            raise RuntimeError(errors)
        if page.locator("main").evaluate("el => el.scrollHeight > el.clientHeight"):
            raise RuntimeError(f"Check frame height for {language}/{name}")
        print(language, name)
        page.screenshot(path=directory / f"{name}.png", animations="disabled")
        if nav == "radar":
            page.keyboard.press("Escape")
    page.locator('[data-settings-cat="3"]').click()
    limits = page.get_by_test_id("speed-limits")
    limits.get_by_text("chrome.exe", exact=True).wait_for()
    assert "60" in limits.inner_text()
    extra(page, language, "speed-limits", errors)
    page.locator('[data-testid="scenarios"]').click()
    page.locator('[data-testid="regional-dns-select"]').wait_for()
    extra(page, language, "scenarios", errors)
    page.locator('[data-settings-cat="4"]').click()
    page.locator('[data-testid="diagnostics"]').click()
    page.locator('.diagnostic-preview').wait_for()
    extra(page, language, "diagnostics", errors)
    page.locator('dialog .primary').click()
    assert page.evaluate("calls.includes('saveDiagnostics')")
    page.locator('[data-settings-cat="0"]').click()
    page.locator('#guard-card button').click()
    page.locator('dialog .guard-callout').wait_for()
    extra(page, language, "guard", errors)
    context.close()


def extra(page, language, name, errors):
    for w, h in [(1180, 828), (800, 600)]:
        page.set_viewport_size({"width": w, "height": h})
        page.mouse.move(0, 0)
        page.wait_for_timeout(300)
        if errors:
            raise RuntimeError(errors)
        assert page.evaluate("Array.from(document.querySelectorAll('dialog, main')).every(el => el.scrollWidth <= el.clientWidth + 1)")
        folder = ROOT / "artifacts/stage16" / language
        folder.mkdir(parents=True, exist_ok=True)
        data = page.screenshot(path=folder / f"{name}-{w}.png", animations="disabled")
        if w == 1180 and name in ('welcome', 'connect', 'scenarios', 'diagnostics'):
            (SHOTS / language / f"{name}.png").write_bytes(data)
    page.set_viewport_size({"width": 1180, "height": 828})


def first_launch(browser, language, method):
    context = browser.new_context(locale=language, viewport={"width": 1180, "height": 828},
                                  timezone_id="UTC", device_scale_factor=1.5, service_workers="block")
    page = context.new_page()
    page.clock.set_fixed_time("2026-06-15T10:24:00Z")
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("requestfailed", lambda req: errors.append(req.url))
    page.route("**/*", lambda route: route.fulfill(path=FILES[route.request.url])
               if route.request.url in FILES else route.abort())
    portable = method != 'link'
    custom = method == 'file'
    page.add_init_script(f"window.firstLaunch=true;window.portable={str(portable).lower()};"
                         f"window.customDataFolder={str(custom).lower()};" + HOST)
    page.set_default_timeout(5000)
    page.goto(URL)
    page.locator("dialog #source-input-field").wait_for()
    assert page.locator(".start-language select").input_value() == language
    for parent in ('dialog', '.intro'):
        hint = page.locator(parent + ' [data-testid="custom-data-hint"]')
        assert hint.count() == int(custom)
        if custom:
            assert 'CARBONVPN_DATA_DIR' in hint.inner_text()
    if not portable:
        extra(page, language, "welcome", errors)
    submit = page.locator("dialog .primary")
    if method == 'link':
        page.locator("dialog #source-input-field").fill("https://demo.example/sample")
        submit.click()
    elif method == 'file':
        page.locator('dialog [data-testid="import-config-file-btn"]').click()
    else:
        page.locator('dialog .qr-methods button').first.click()
    page.locator('[data-testid="import-preview"]').wait_for()
    assert not page.evaluate("calls.includes('reviewImport')")
    if not portable:
        extra(page, language, "source", errors)
    submit.click()
    page.locator('[data-testid="import-result"]').wait_for()
    assert not page.evaluate("calls.includes('acceptImport')")
    if not portable:
        extra(page, language, "result", errors)
    submit.click()
    page.locator('[data-testid="first-connection"]').wait_for()
    assert page.locator("dialog select").last.input_value() == ('SystemProxy' if portable else 'Tun')
    if method != 'qr':
        extra(page, language, "proxy" if portable else "connect", errors)
    submit.click()
    page.locator('dialog [role="alert"]').wait_for()
    if not portable:
        extra(page, language, "retry", errors)
    page.evaluate("window.allowProbe=true")
    submit.click()
    page.locator('dialog [role="status"]').wait_for()
    if not portable:
        extra(page, language, "success", errors)
    assert page.evaluate("calls.filter(c => c==='startCore').length===1 && !calls.includes('setGuard')")
    if errors:
        raise RuntimeError(errors)
    print(language, method, "OK")
    context.close()


def provider_template(browser):
    context = browser.new_context(service_workers="block")
    page = context.new_page()
    page.route("**/*", lambda route: route.abort())
    template = (ROOT / "docs/providers/examples/bot-import-page.html").read_text(encoding="utf-8")
    target = "https://provider.test/sub/demo?a=b%2Bc&format=yaml"
    for source in (target, "https://user@provider.test/", "http://provider.test/", "bad"):
        fragment = urlencode({"url": source, "name": "Demo + 中文"})
        page.goto("about:blank#" + fragment)
        page.set_content(template)
        button = page.locator("#openBtn")
        if source == target:
            assert button.is_visible()
            link = urlsplit(button.get_attribute("href"))
            assert (link.scheme, link.netloc) == ("carbonvpn", "import")
            assert parse_qs(link.query) == {"url": [target], "name": ["Demo + 中文"]}
            assert "provider.test" in page.locator("#lead").inner_text()
            assert "demo" not in page.locator("#lead").inner_text()
        else:
            assert not button.is_visible() and not page.locator("#copyBtn").is_visible()
    context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-only", action="store_true")
    if parser.parse_args().test_only:
        SHOTS = ROOT / "artifacts/stage16/screenshots"
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        provider_template(browser)
        for language in ("en", "ru", "zh-CN"):
            capture(browser, language)
            for method in ("link", "file", "qr"):
                first_launch(browser, language, method)
        browser.close()
