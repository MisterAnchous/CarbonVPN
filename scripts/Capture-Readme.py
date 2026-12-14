"""Capture the built WebView UI in fresh Chromium contexts with a synthetic IPC host."""
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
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
    guardState: 'off', ruDirect: {enabled:false}, adBlock: {enabled:true, applied:true},
    subscription: {
      title: local('Demo', 'Демо', '演示'), hasSourceUrl: true, maskedSourceUrl: '',
      uploadBytes: 2400000000, downloadBytes: 16800000000, totalBytes: 100000000000,
      nodeCount: servers.length, updatedAt: new Date(now-300000).toISOString(), announceText: '', expireUnix: 0,
    },
    totalDownloadBytes: 2940000000, totalUploadBytes: 424000000,
    downloadSpeedBps: 7040000, uploadSpeedBps: 920000,
  };
  let listener;
  const emit = data => listener({data});
  const replies = {
    getState: state, getUiPreferences: {language, accent: 'carbon', systemAllowed: false, visible: true},
    getPingRunStatus: null, getPendingDeepLink: null, uiReady: {ok:true}, canUndoBackup: false,
  };
  window.chrome ??= {};
  window.chrome.webview = {
    addEventListener(_, fn) { listener = fn; },
    postMessage(message) {
      const {id, action} = JSON.parse(message);
      if (!(action in replies)) throw Error('Unexpected request: ' + action);
      emit({type:'response', id, ok:true, data:replies[action]});
      if (action === 'uiReady') {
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
    directory = ROOT / "docs/screenshots" / language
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
    context.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for language in ("en", "ru", "zh-CN"):
            capture(browser, language)
        browser.close()
