"""Capture the built WebView UI in fresh Chromium contexts with a synthetic IPC host."""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import argparse
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from playwright.sync_api import expect, sync_playwright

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
  const empty = {...state, firstRun:true, initialSetupPending:true, simpleMode:true, autostartEnabled:false, autostartStatus:'off', customDataFolder:window.customDataFolder, coreRunning:false, activeConnectionMode:null,
    serviceModeAvailable: !window.portable, connectedSinceUtc:null, mainConfirmed:false, activeMainNode:null,
    servers:[], countries:[], subscriptions:[], tunnels:[], tunnelStatuses:{}, favoriteServers:[],
    subscription:{...state.subscription, hasSourceUrl:false, nodeCount:0, title:'', updatedAt:null}};
  window.reads=0;
  Object.defineProperty(navigator, 'clipboard', {value:{readText:async()=>{
    ++window.reads;
    if(window.clipboardDenied)throw new DOMException('Denied','NotAllowedError');
    return 'https://demo.example/sample';
  }}});
  if (setup) Object.assign(state, {simpleMode:true, autostartEnabled:false, autostartStatus:'off', tunnels:[], coreRunning:false, activeConnectionMode:null,
    serviceModeAvailable: !window.portable, connectedSinceUtc:null, mainConfirmed:false, activeMainNode:null});
  if (setup && !window.portable) {
    state.servers = servers.slice(0, 2);
    state.countries = countries.slice(0, 2);
    state.subscription.nodeCount = 2;
  }
  const preview = {token:'source', description:'https://demo.example/••••', scheme:'https', isLocal:false};
  const diagnostics = {schema:3, customDataFolder:false, autostart:'current',
    lastSubscriptionCheck:{result:'Validated',httpStatus:200,deviceIdRequested:false,deviceIdSent:false,crossOrigin:false},
    storage:{missing:0,locked:0,invalid:0,decryptionFailed:0,unlinked:0,disabled:0,pendingRecovery:0},
    installation:'installer',bundledRuntime:true,updateStage:'idle',recoveredProfiles:0,unreadableProfiles:0,
    version:'__VERSION__.0', windowsBuild:26100, mode:'tun', serviceAvailable:true,
    elevated:false, running:true, proxyApplied:false, mainEnabled:true, mainConfirmed:true, blocked:false,
    direct:false, guardEnabled:false, guard:'off', fakeIp:false, ipv6:false, profiles:1, servers:5,
    tunnels:3, hasError:false};
  window.calls = [];
  let listener;
  const emit = data => listener({data});
  window.botLink = () => emit({type:'event',event:'deepLinkImport',data:{...preview,
    token:'bot',description:'https://replacement.example/••••',scheme:'carbonvpn'}});
  window.simulateLogon = () => emit({ type:'event',event:'state',data:{...state,
    mainConfirmed:false,coreRunning:false,activeMainNode:null,routeHealth:[],starting:true,waitingForNetwork:true}});
  window.showLongFailure = () => emit({type:'event',event:'state',data:{...state,
    coreRunning:false,starting:false,lastError:'Long test failure '.repeat(350)}});
  const replies = {
    inspectSource:preview, scanQr:preview, importConfigFile:{...preview,scheme:'file',isLocal:true,description:'YAML · 5'},
    reviewImport:{token:'review', firstRoute:window.firstRoute || 'automatic', count:window.portable ? 5 : 2, skipped:window.portable ? 1 : 0}, acceptImport:state, forgetQr:true, dismissWelcome:true,
    startCore:state, setConnectionMode:state, setAutostart:state, getReports:{decided:true,clientId:null}, supportFile:true, retryRoutes:state,
    previewDiagnostics:JSON.stringify(diagnostics,null,2), saveDiagnostics:true,
    getState: setup ? empty : state, getUiPreferences: {language, accent: 'carbon', systemAllowed: false, visible: true},
    analyzeRoute:{prediction:{priority:9,source:'Default',kind:'MATCH',value:'',
      target:'COUNTRY_NL',fallback:'REJECT',dns:'default'},conflicts:[],affected:[]},
    getPingRunStatus: null, getPendingDeepLink: null, uiReady: {ok:true}, canUndoBackup: false,
  };
  window.chrome ??= {};
  window.chrome.webview = {
    addEventListener(_, fn) { listener = fn; },
    postMessage(message) {
      const {id, action, payload} = JSON.parse(message);
      window.calls.push(action);
      if(action === 'inspectSource' && payload.source==='bad')
        return emit({type:'response',id,ok:false,error:'Invalid URL '.repeat(400)});
      if(action === 'reviewImport'){
        window.checkedToken=payload.importToken;
        if(window.holdReview) {
          window.resolveFirst=()=>emit({type:'response',id,ok:true,data:replies.reviewImport});
          return;
        }
      }
      if(action === 'forgetQr')window.forgotten=payload.token;
      if (action === 'setConnectionMode') state.connectionMode = payload.mode;
      if (action === 'acceptImport') window.accepted=payload.setup;
      if (action === 'setAutostart') {
        if (!payload.enabled || !payload.startMinimized) throw Error('unexpected startup');
        state.autostartEnabled=true;
      }
      if (action === 'startCore') Object.assign(state, {coreRunning:true, activeConnectionMode:state.connectionMode,
        mainConfirmed:false, systemProxyActive:window.portable, activeMainNode:'Amsterdam',
        routeHealth:[{group:'MAIN-VPN',state:'retrying'}]});
      window.confirmStandby=()=>emit({type:'event',event:'state',data:{...state,
        mainConfirmed:true, activeMainNode:'Helsinki', routeHealth:[{group:'MAIN-VPN',state:'verified'}]}});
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
""".replace("__VERSION__", json.loads((ROOT / "ui/package.json").read_text(encoding="utf-8"))["version"])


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
        page.mouse.move(0, 0)
        page.evaluate("document.fonts.ready")
        page.wait_for_timeout(450)
        if errors:
            raise RuntimeError(errors)
        if page.locator("main").evaluate("el => el.scrollHeight > el.clientHeight"):
            raise RuntimeError(f"Check frame height for {language}/{name}")
        print(language, name)
        page.screenshot(path=directory / f"{name}.png", animations="disabled")
    page.locator('[data-settings-cat="3"]').click()
    limits = page.get_by_test_id("speed-limits")
    limits.locator('[title="chrome.exe"]').wait_for()
    assert "60" in limits.inner_text()
    extra(page, language, "speed-limits", errors)
    page.get_by_test_id('regional-rules').wait_for()
    extra(page, language, "scenarios", errors)
    page.locator('[data-settings-cat="4"]').click()
    page.get_by_test_id('support-file').click()
    extra(page, language, "diagnostics", errors)
    assert page.evaluate("calls.includes('supportFile')")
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
        if name in ('scenarios', 'speed-limits'):
            key = 'regional-rules' if name == 'scenarios' else 'speed-limits'
            section = page.get_by_test_id(key)
            section.evaluate("el => el.scrollIntoView({block:'start',behavior:'instant'})")
            box = page.get_by_test_id(key).bounding_box()
            assert box and 0 <= box['y'] and box['y'] + box['height'] <= h, (name, w, box)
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
    page.locator("dialog #paste-link").wait_for()
    assert page.evaluate("reads===0 && calls.every(c=>c!=='inspectSource')")
    assert page.locator(".start-language select").input_value() == language
    for parent in ('dialog',):
        hint = page.locator(parent + ' [data-testid="custom-data-hint"]')
        assert hint.count() == int(custom)
        if custom:
            assert 'CARBONVPN_DATA_DIR' in hint.inner_text()
    if not portable:
        extra(page, language, "welcome", errors)
    submit = page.locator("dialog .dialog-actions .primary")
    if method == 'link':
        page.locator("dialog #paste-link").click()
        assert page.evaluate("reads===1 && calls.filter(c=>c==='inspectSource').length===1")
    else:
        page.locator("dialog [aria-expanded=false]").click()
        if method == 'file':
            page.locator('dialog [data-testid="import-config-file-btn"]').click()
        else:
            page.locator('dialog .qr-methods button').first.click()
    page.locator('[data-testid="import-preview"]').wait_for()
    description = page.get_by_test_id('import-preview').locator('p').inner_text()
    expect(submit).to_have_accessible_description(re.compile(re.escape(description)), timeout=1500)
    warning = page.get_by_test_id('import-privacy').inner_text(timeout=1200)
    expect(submit).to_have_accessible_description(re.compile(re.escape(warning)), timeout=1500)
    assert ("IP" in warning) == (method != 'file')
    assert not page.evaluate("calls.includes('reviewImport')")
    if not portable:
        extra(page, language, "source", errors)
    submit.click()
    page.locator('[data-testid="import-result"]').wait_for()
    assert not page.evaluate("calls.includes('acceptImport')")
    if not portable:
        assert '2' in page.get_by_test_id("import-result").inner_text()
        extra(page, language, "result", errors)
    assert page.locator("dialog select").last.input_value() == ('SystemProxy' if portable else 'Tun')
    assert all(c.is_checked() for c in page.locator(".setup-options input").all())
    scope = page.locator(".setup-options p").first.inner_text()
    expect(submit).to_have_accessible_description(re.compile(re.escape(scope)), timeout=1500)
    for check in page.locator(".setup-options input").all():
        expect(check).to_have_accessible_name(re.compile(r"\S+"))
    if method != 'qr':
        extra(page, language, "proxy" if portable else "connect", errors)
    page.set_viewport_size({"width": 400, "height": 300})
    assert page.locator(".setup-options p").first.evaluate('''el => {
        const box = el.getBoundingClientRect();
        const x = box.left + box.width / 2;
        return [box.top + 1, box.bottom - 1].every(y => el.contains(document.elementFromPoint(x, y)));
    }'''), (language, method, "coverage must be visible before connecting")
    page.set_viewport_size({"width": 1180, "height": 828})
    submit.click()
    page.locator('.simple-home button.primary').wait_for()
    page.wait_for_function("calls.includes('startCore')")
    assert page.evaluate("accepted") == {"autoUpdate": method != 'file', "recovery": True}
    assert page.evaluate("calls.filter(c => c==='setAutostart').length===1 && !calls.includes('selectMainCountry')")
    assert not page.locator('.simple-emblem[data-connected=true]').count()
    if not portable:
        extra(page, language, "retry", errors)
    if portable:
        page.locator('.simple-home .primary').click()
        page.wait_for_function("calls.includes('retryRoutes')")
    else:
        assert not page.evaluate("calls.includes('retryRoutes')")
    page.evaluate("confirmStandby()")
    page.locator('.simple-emblem[data-connected=true]').wait_for()
    expect(page.get_by_role('heading', level=1)).to_have_count(1)
    assert page.locator('main h1').evaluate("e => !!e.closest('[aria-live=polite]')")
    if not portable:
        extra(page, language, "success", errors)
        page.evaluate("""() => simulateLogon()""")
        page.locator('.simple-home [data-connected=false]').wait_for()
        assert 'retryRoutes' not in page.evaluate("calls")
        extra(page, language, "morning", errors)
    assert page.evaluate("calls.filter(c => c==='startCore').length===1 && !calls.includes('setGuard')")
    if errors:
        raise RuntimeError(errors)
    print(language, method, "OK")
    context.close()


def restricted_first_route(browser, language):
    context = browser.new_context(locale=language, viewport={"width": 800, "height": 600},
        service_workers="block", reduced_motion="reduce")
    errors = []
    for kind in ('fixed', 'unavailable', 'metered'):
        page = context.new_page()
        page.route("**/*", lambda route: route.fulfill(path=FILES[route.request.url])
                   if route.request.url in FILES else route.abort())
        page.set_default_timeout(4000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        submit = page.locator('dialog .dialog-actions .primary')
        page.add_init_script(f"window.firstLaunch=true;window.firstRoute='{kind}';" + HOST)
        page.goto(URL)
        page.locator('dialog #paste-link').click()
        submit.click()
        result = page.get_by_test_id('import-result')
        result.wait_for()
        note = result.locator('[data-first-route]')
        note.wait_for()
        expect(submit).to_have_accessible_description(re.compile(re.escape(note.inner_text())))
        assert not page.evaluate("calls.includes('startCore') || calls.includes('acceptImport')")
        if kind == 'unavailable':
            assert submit.is_disabled()
            page.locator('dialog .dialog-actions .soft').click()
            assert not page.evaluate("calls.includes('acceptImport')")
            continue
        if kind == 'metered':
            assert 'LTE' in note.inner_text()
            pay = page.locator('[data-allow-metered]')
            assert submit.is_disabled() and not pay.is_checked()
            assert pay.is_visible()
            pay.check()
            pay.uncheck()
            assert submit.is_disabled()
            pay.check()
            extra(page, language, 'metered', errors)
        assert not page.locator('dialog [data-backup-choice]').count()
        submit.press('Enter')
        page.wait_for_function("calls.includes('startCore')")
        choice = page.evaluate('accepted')
        assert not choice['recovery'] and choice.get('allowMetered', False) == (kind == 'metered')
    assert not errors, errors
    context.close()
    print(language, 'mandatory hop, unsupported first route and metered consent OK')


def import_boundaries(browser, language, scale, scheme):
    context = browser.new_context(locale=language, viewport={"width": 800, "height": 600},
        device_scale_factor=scale, color_scheme=scheme, reduced_motion="reduce", service_workers="block")
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("requestfailed", lambda req: errors.append(req.url))
    page.route("**/*", lambda route: route.fulfill(path=FILES[route.request.url])
               if route.request.url in FILES else route.abort())
    page.add_init_script("window.firstLaunch=true;" + HOST)
    page.set_default_timeout(5000)
    page.goto(URL)
    paste = page.locator('#paste-link')
    submit = page.locator('dialog .dialog-actions .primary')
    cancel = page.locator('dialog .dialog-actions .soft')
    domain = page.get_by_test_id('import-preview')
    home = page.locator('.simple-home button.primary')

    def visible_action(button):
        button.wait_for()
        assert button.is_enabled()
        assert button.evaluate("""node => {
          const box = node.getBoundingClientRect();
          return box.top >= 0 && box.bottom <= innerHeight && box.left >= 0 && box.right <= innerWidth &&
            node.contains(document.elementFromPoint(box.x + box.width/2, box.y + box.height/2));
        }""")
        assert page.evaluate("Array.from(document.querySelectorAll('dialog, main')).every(el=>el.scrollWidth<=el.clientWidth+1)")

    page.locator('#paste-link:focus').wait_for()
    assert page.evaluate("reads===0")
    # Focus is set on mount. The native splash waits for two painted frames.
    page.wait_for_function("() => calls.includes('uiReady')")
    assert page.evaluate("reads===0 && !calls.includes('uiFailed')")
    page.keyboard.press('Shift+Tab')
    page.keyboard.press('Tab')
    assert paste.evaluate("el=>el===document.activeElement && parseInt(getComputedStyle(el).outlineWidth)>=2")
    page.evaluate("window.clipboardDenied=true")
    page.keyboard.press('Enter')
    field = page.locator('#source-input-field')
    field.wait_for()
    assert page.evaluate("reads===1 && !calls.includes('inspectSource')")
    field.fill('bad')
    submit.click()
    alert = page.locator('dialog [role=alert]').filter(has_text='Invalid URL')
    alert.wait_for()
    visible_action(cancel)
    if scale == 2:
        page.set_viewport_size({"width": 400, "height": 300})
        field.fill('https://demo.example/sample')
        page.locator('.qr-methods').evaluate("el => el.scrollIntoView({block:'end'})")
        submit.click()
        domain.wait_for()
        expect(submit).to_be_focused()
        assert domain.evaluate('''el => {
            const b = el.getBoundingClientRect();
            const parent = el.closest('dialog').getBoundingClientRect();
            return b.top >= parent.top && b.bottom <= parent.bottom;
        }'''), 'New provider preview inherited the previous scroll position'
        assert page.evaluate("!calls.includes('reviewImport')")
        page.set_viewport_size({"width": 800, "height": 600})
    page.keyboard.press('Escape')
    page.locator('dialog').wait_for(state='detached')
    assert page.evaluate("!calls.includes('reviewImport')")
    page.evaluate("window.clipboardDenied=false")
    home.click()
    paste.click()
    domain.wait_for()
    private_note = page.get_by_test_id('import-privacy').inner_text(timeout=1200)
    assert 'IP' in private_note
    expect(submit).to_have_accessible_description(re.compile(re.escape(private_note)))
    page.keyboard.press('Escape')
    page.locator('dialog').wait_for(state='detached')
    assert page.evaluate("window.forgotten==='source'")
    assert page.evaluate("!calls.includes('reviewImport')")
    home.click()
    paste.click()
    domain.wait_for()
    page.evaluate("window.holdReview=true")
    page.locator('dialog form').evaluate("f=>{f.requestSubmit();f.requestSubmit()}")
    page.locator('dialog button[type=submit]:disabled').wait_for()
    assert page.evaluate("window.checkedToken==='source'")
    assert page.evaluate("calls.filter(c=>c==='reviewImport').length===1")
    visible_action(cancel)
    page.evaluate("botLink()")
    domain.filter(has_text='replacement.example').wait_for()
    page.evaluate("window.holdReview=false;resolveFirst()")
    page.locator('dialog button[type=submit]:enabled').wait_for()
    assert not page.get_by_test_id('import-result').count()
    submit.click()
    page.get_by_test_id('import-result').wait_for()
    assert page.evaluate("window.checkedToken==='bot' && !calls.includes('acceptImport')")
    visible_action(submit)
    visible_action(cancel)

    # Keep the physical test window at 800×600 as display scaling rises.
    # A focus ring behind the action row must not count as a visible control.
    page.set_viewport_size({"width": round(800 / scale), "height": round(600 / scale)})
    expect(submit).to_be_focused()
    visible_action(submit)
    options = page.locator('.setup-options')
    checks = options.locator('input').all()
    assert len(checks) == 3
    for target in [cancel, options.locator('summary'), *reversed(checks)]:
        page.keyboard.press('Shift+Tab')
        expect(target).to_be_focused()
        visible_action(target)
        assert target.evaluate('''el => {
            const box = el.getBoundingClientRect();
            const x = box.x + box.width / 2;
            return [box.top + 2, box.bottom - 2].every(y => el.contains(document.elementFromPoint(x, y)));
        }'''), (language, scale, 'covered focus')
    cancel.click()
    page.locator('dialog').wait_for(state='detached')
    assert page.evaluate("window.forgotten==='bot'")
    page.set_viewport_size({"width": 800, "height": 600})
    home.click()
    paste.click()
    page.evaluate("window.holdReview=true;window.checkedToken=null")
    submit.click()
    page.locator('dialog button[type=submit]:disabled').wait_for()
    assert page.evaluate("window.checkedToken==='source'")
    cancel.click()
    page.locator('dialog').wait_for(state='detached')
    page.evaluate("resolveFirst();showLongFailure()")
    page.locator('.simple-home [role=alert]').wait_for()
    visible_action(home)
    assert not page.locator('dialog').count()
    assert page.evaluate("!calls.includes('acceptImport') && !calls.includes('startCore')")
    assert not errors, errors
    context.close()
    print(language, scale, scheme, "clipboard, keyboard, stale bot response, cancel, long errors OK")


def provider_template(browser):
    folder = ROOT / "docs/providers/examples"
    out = ROOT / "artifacts/provider"
    out.mkdir(parents=True, exist_ok=True)
    start = "https://provider.test/open-carbonvpn.html"
    script = "https://provider.test/qrcode.js"
    target = "https://provider.test/sub/demo?a=b%2Bc&format=yaml"
    for language, theme, width in [("en", "light", 800), ("ru", "dark", 360), ("zh-CN", "light", 320)]:
        context = browser.new_context(service_workers="block", locale=language, color_scheme=theme,
                                      viewport={"width": width, "height": 600})
        requested = []

        def serve(route):
            uri = route.request.url
            requested.append(uri)
            if uri == start:
                route.fulfill(path=folder / "bot-import-page.html", content_type="text/html; charset=utf-8")
            elif uri == script:
                route.fulfill(path=folder / "qrcode.js", content_type="text/javascript")
            else:
                route.abort()

        page = context.new_page()
        page.set_default_timeout(5000)
        page.route("**/*", serve)
        page.add_init_script("""Object.defineProperty(navigator, 'clipboard', {value: {writeText: async value => {
            if (window.deny) throw new DOMException('Denied');
            window.copied = value;
        }}})""")
        button = page.locator("#openBtn")
        cases = (target, "https://user@provider.test/", "http://provider.test/", "bad",
                 "https://foreign.test/secret", "https://provider.test.unrelated.invalid/", "https://provider.test:9000/")
        for source in cases:
            fragment = urlencode({"url": source, "name": "Demo + 中文"})
            page.goto(start + "#" + fragment)
            page.wait_for_url(start)
            assert page.url == start
            assert page.locator("html").get_attribute("lang") == language
            assert page.locator("#download").is_visible()
            version = json.loads((ROOT / "ui/package.json").read_text(encoding="utf-8"))["version"]
            assert page.locator("#download").get_attribute("href") == (
                f"https://github.com/MisterAnchous/CarbonVPN/releases/download/v{version}/CarbonVPN-Setup-{version}-win-x64.exe")
            assert version in page.locator("#download").inner_text()
            if source != target:
                assert not button.is_visible() and not page.locator("#copyBtn").is_visible()
                continue
            assert requested == [start] and button.is_visible()
            link = urlsplit(button.get_attribute("href"))
            assert (link.scheme, link.netloc) == ("carbonvpn", "import")
            assert parse_qs(link.query) == {"url": [target], "name": ["Demo + 中文"]}
            assert "provider.test" in page.locator("#lead").inner_text()
            assert "demo" not in page.locator("body").inner_text()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=out / f"{language}.png", full_page=True)
            page.locator("#copyBtn").press("Enter")
            assert page.evaluate("window.copied") == target
            page.evaluate("window.deny = true")
            page.locator("#copyBtn").click()
            assert page.locator("#manual").input_value() == target
            page.locator("#qrBtn").click()
            canvas = page.locator("canvas")
            canvas.wait_for()
            assert not page.locator("#manual").input_value()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            if language == "ru":
                canvas.screenshot(path=out / "synthetic-qr.png")
            page.locator("#qrBtn").click()
            assert not canvas.is_visible()
            assert requested == [start, script]
            assert page.evaluate("document.querySelector('canvas').width === 0")
        assert set(requested) == {start, script}
        context.close()
    print("Provider page, same-origin fragment, clipboard fallback, local QR and no external requests OK")


def provider_pilot(browser):
    context = browser.new_context(service_workers="block", viewport={"width": 980, "height": 720})
    page = context.new_page()
    requests = []
    page.on("request", lambda req: requests.append(req.url))
    page.route("**/*", lambda route: route.abort())
    page.set_content((ROOT / "docs/providers/pilot.html").read_text(encoding="utf-8"))
    status = page.locator("#decision")
    assert "недостаточно" in status.inner_text()
    page.locator("#breaches1").fill("1")
    assert "Остановите" in status.inner_text()
    # Entirely synthetic, including non-completers and user-days lost.
    page.evaluate("""() => {
      for (const field of document.querySelectorAll('input')) field.value='0';
      for (const i of [0,1]) {
        const sample = {starts:110,opens:100,eligible:100,fast:90,finished:94,people:100,duration:14,
          days:1100,renewals:2,updates:1,noRepairs: i ? 98 : 90,repairs: i ? 2 : 11,
          minutes: i ? 100 : 150,attempts:200,done:196,first: i ? 10 : 22,support: i ? 110 : 220};
        for (const [k,v] of Object.entries(sample)) document.getElementById(k+i).value=v;
      }
      document.querySelector('input').dispatchEvent(new Event('input'));
    }""")
    assert "Численные условия" in status.inner_text()
    assert page.locator("#rates tbody tr").nth(1).locator("td").last.inner_text() == "90%"
    assert page.locator("#rates tbody tr").nth(2).locator("td").first.inner_text() == "1"
    assert page.locator("#rates tbody tr").nth(9).locator("td").last.inner_text() == "100"
    page.locator("#fast1").fill("89")
    assert "отложить" in status.inner_text()
    page.locator("#fast1").fill("101")
    assert "Проверьте" in status.inner_text()
    page.locator("#fast1").fill("")
    assert "недостаточно" in status.inner_text()
    page.locator("#fast1").fill("90")
    page.locator("#updates1").fill("0")
    assert "продлением" in status.inner_text()
    page.locator("#starts1").fill("-1")
    assert "Проверьте" in status.inner_text()
    page.set_viewport_size({"width": 360, "height": 640})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not requests
    context.close()
    print("Offline pilot sheet, missing data, safety stop, invalid denominators and outcomes OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-only", action="store_true")
    if parser.parse_args().test_only:
        SHOTS = ROOT / "artifacts/stage16/screenshots"
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        provider_template(browser)
        provider_pilot(browser)
        for language in ("en", "ru", "zh-CN"):
            capture(browser, language)
            restricted_first_route(browser, language)
            for scale, scheme in ((1.25, 'light'), (1.5, 'dark'), (2, 'light')):
                import_boundaries(browser, language, scale, scheme)
            for method in ("link", "file", "qr"):
                first_launch(browser, language, method)
        browser.close()
