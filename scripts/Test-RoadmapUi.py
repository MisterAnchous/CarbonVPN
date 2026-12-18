"""Check the shipped UI at 800x600. Only a synthetic local WebView can answer."""
import runpy
from pathlib import Path

from playwright.sync_api import sync_playwright

base = runpy.run_path(str(Path(__file__).with_name('Test-UiFeatures.py')))
origin, dist = base['origin'], base['dist']
assets = {origin+'index.html': dist/'index.html'}
assets.update({origin+'assets/'+p.name: p for p in (dist/'assets').iterdir()})
frames = base['repo'] / 'artifacts' / 'roadmap-ui'
frames.mkdir(parents=True, exist_ok=True)

setup = r"""
  const sampleServers=s.servers;
  const sampleSubscriptions=s.subscriptions;
  const summary=s.subscription;
  s.language=navigator.language;
  s.firstRun=true;
  s.servers=[];s.subscriptions=[];
  s.coreRunning=false;s.mainVpnEnabled=false;
  s.subscription={nodeCount:0,hasSource:false,loaded:false};
  s.zapret={state:'ready', installed:true, available:true, preference:0, running:0, conflicts:2, revision:1};
  window.s=s;
  window.addDemo=()=>emitState({firstRun:false,servers:sampleServers,subscriptions:sampleSubscriptions,
    subscription:summary,
    mainVpnEnabled:true,coreRunning:true,mainConfirmed:true,
    routeHealth:[{group:'MAIN-VPN',state:'verified'}]});
  window.playing=false;
"""
actions = r"""
        case 'dismissWelcome':s.firstRun=false;return send(true);
        case 'zapret': {
          const z=s.zapret;
          if(payload.action==='auto'){
            if(!payload.confirmDirect || payload.mode!==1)throw Error('direct consent');
            Object.assign(z,{state:'running',running:1,preference:1});
          }
          if(payload.action==='test') z.videoReachable=true;
          if(payload.action==='disable')Object.assign(z,{state:'ready',running:0,preference:0});
          return send(s);
        }
        case 'setMainRecovery':s.mainRecovery=payload;return send(s);
        case 'saveTunnel':return send(s);
        case 'retryRoutes':return send(s);
        case 'stopCore':s.waitingForNetwork=false;s.coreRunning=false;return send(s);
        case 'setSimpleMode':
          s.simpleMode=payload.enabled;
          if(payload.express || payload.autostart) s.mainVpnEnabled=true;
          if(payload.recovery) s.mainRecovery=payload.recovery;
          return send(s);
        case 'personalServer':{
          const token='mock-transaction', fingerprint='SHA256:'+'A'.repeat(43);
          switch(payload.action){
            case 'fingerprint':return send({state:'fingerprint',token,fingerprint});
            case 'inspect':
              if(payload.fingerprint!==fingerprint || !payload.password)throw Error('unverified login');
              return send({state:'ready',token,memoryMb:512,freeMb:950});
            case 'install':return send({state:'preview',token,count:1,serviceMb:37,
              tcp:true,tcpUdp:true,quic:false,quicUdp:false});
            case 'save':return send({state:'saved'});
            case 'cancel':return send({state:'cancelled'});
          }
          throw Error('unexpected deployment action');
        }
        case 'game':{
          const status={eligible:s.servers.map(n=>n.id),primary:s.servers[0].id,
            cs2:true,discord:true,playing:window.playing,voice:window.playing,
            gameBytes:window.playing?560000:0,voiceBytes:window.playing?120000:0,
            route:window.playing?s.gameServer:undefined};
          switch(payload.action){
            case 'status':return send({state:'ready',status});
            case 'measure':return send({state:'measured',status,token:'comparison',
              scores:payload.servers.map((server,i)=>({server,replies:8,typicalMs:50-i*15,
                worstMs:60-i*15,jitterMs:5,spikes:0,suggested:i===1}))});
            case 'apply':
              if(window.playing||payload.token!=='comparison')throw Error('invalid selection');
              emitState({gameServer:payload.server});return send({state:'applied',status});
            case 'history':return send({state:'history',history:{matches:[],comparisons:[]}});
            case 'record':return send({state:'history',history:{matches:[payload.match],comparisons:[]}});
            case 'cancel':return send({state:'cancelled'});
          }
          throw Error('unexpected game action');
        }
"""
mock = (base['mock'].replace("  window.s=s;", setup)
        .replace('language:"ru"', 'language:navigator.language')
        .replace("switch(action){", "switch(action){"+actions, 1))


def run(browser, lang):
    page = browser.new_page(locale=lang, viewport={'width': 800, 'height': 600})
    page.set_default_timeout(5500)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('console', lambda e: errors.append(e.text) if e.type == 'error' else None)
    page.route('**/*', lambda r: r.fulfill(path=assets[r.request.url]) if r.request.url in assets else r.abort())
    page.add_init_script(mock)
    page.goto(origin+'index.html')
    page.wait_for_function('() => window.ready')
    loc, ev = page.locator, page.evaluate

    def frame(name):
        page.wait_for_timeout(310)
        assert not errors, (lang, name, errors)
        assert not loc('[data-toast-kind="error"]').count(), (lang, name)
        overflow = ev("""()=>[...document.querySelectorAll('main,dialog[open],.tool-panel,.recovery-edit,.game-view,.simple-setup,.categories')]
           .filter(e=>e.clientWidth && e.scrollWidth-e.clientWidth>2)
           .map(e=>[e.className,e.scrollWidth,e.clientWidth])""")
        assert not overflow, (name, overflow)
        assert 'cvpn-' not in loc('body').inner_text(), name
        page.screenshot(path=frames/f'{lang}-{name}.png')

    def last(action):
        return ev("a=>window.calls.filter(x=>x.action===a).at(-1)?.payload", action)

    def nav(name):
        loc(f'[data-nav="{name}"]').click()

    def cat(index):
        loc(f'[data-settings-cat="{index}"]').click()

    try:
        # Without a subscription only YouTube is permitted by the synthetic routing rules.
        loc('dialog button.soft.w-full').wait_for()
        frame('welcome')
        loc('dialog button.soft.w-full').click()
        zap = page.get_by_test_id('zapret-panel')
        zap.wait_for()
        assert zap.locator('.tool-options input').nth(1).is_disabled()
        assert zap.locator('.primary').is_disabled()
        zap.locator('input[type=checkbox]').last.check()
        frame('zapret')
        zap.locator('.primary').click()
        zap.locator('.tool-ok').wait_for()
        assert last('zapret')['mode'] == 1
        zap.locator('button.soft:visible').first.click()
        assert last('zapret')['action'] == 'test'
        ev('()=>emitState({coreRunning:true,mainVpnEnabled:true,mainConfirmed:true,mainBlocked:false,mainDirect:false,chromeCompatibilityEnabled:false})')
        page.get_by_test_id('zapret-chrome').wait_for()
        vpn = zap.locator('h2 + span')
        active = vpn.inner_text()
        ev('()=>emitState({mainConfirmed:false})')
        page.wait_for_function("args=>document.querySelector('[data-testid=zapret-panel] h2 + span').textContent!==args", arg=active)
        pending = vpn.inner_text()
        ev('()=>emitState({mainBlocked:true})')
        page.wait_for_function("args=>!args.includes(document.querySelector('[data-testid=zapret-panel] h2 + span').textContent)", arg=[active,pending])
        ev('()=>emitState({chromeCompatibilityEnabled:true,mainConfirmed:true,mainBlocked:false})')
        page.get_by_test_id('zapret-chrome').wait_for(state='hidden')
        zap.locator('button.soft:visible').nth(1).click()
        ev('()=>addDemo()')
        nav('dashboard')
        ev('''()=>{window.pin=s.mainPinnedServer;s.servers[0].requiresHop=true;
           emitState({mainPinnedServer:s.servers[0].id||s.servers[0].name})}''')
        loc('.main-recovery input:disabled').wait_for()
        ev('()=>{s.servers[0].requiresHop=false;emitState({mainPinnedServer:window.pin})}')
        loc('.main-recovery input').click()
        loc('.recovery-edit select').select_option('strict')
        assert loc('dialog .primary').is_disabled()
        loc('.recovery-countries input').first.check()
        frame('countries')
        loc('dialog .primary').click()
        assert loc('.main-recovery input').is_checked()
        assert last('setMainRecovery') == dict(enabled=True, restricted=True, countries=['DE'])
        ev('''()=>{s.servers[0].requiresHop=true;emitState({mainPinnedServer:s.servers[0].id||s.servers[0].name})}''')
        loc('.main-recovery input:disabled').wait_for()
        loc('.main-recovery > button').click()
        assert loc('.recovery-countries input').first.is_checked()
        loc('dialog button.soft').last.click()
        ev('''()=>{s.servers[0].requiresHop=false;emitState({mainPinnedServer:window.pin,hasMoscowServers:true})}''')
        nav('tunnels')
        loc('button[data-priority-toggle] + button').click()
        loc('#tunnel-edit input[type=text]').first.fill('Discord')
        mode = loc('#tunnel-edit select').first
        mode.select_option('MoscowAuto')
        loc('.recovery-edit input').first.check()
        assert loc('.recovery-edit + p').inner_text()
        mode.select_option('MainVpn')
        assert not loc('.recovery-edit').count()
        mode.select_option('PinnedServer')
        loc('#tunnel-edit .max-h-40 button').first.click()
        loc('.recovery-edit input').first.check()
        loc('.recovery-edit select').select_option('strict')
        assert loc('button[form=tunnel-edit]').is_disabled()
        loc('.recovery-countries input').nth(1).check()
        assert loc('.drawer footer p.text-amber-300').count() == 1
        loc('.recovery-edit').scroll_into_view_if_needed()
        frame('tunnel')
        loc('.recovery-edit select').select_option('any')
        assert loc('.drawer footer p.text-amber-300').count() == 0
        loc('button[form=tunnel-edit]').click()
        loc('#tunnel-edit').wait_for(state='hidden')
        rule = last('saveTunnel')
        assert rule['routeMode']=='PinnedServer' and rule['targetKey']
        assert rule['recovery']['enabled'] and not rule['recovery']['restricted']
        assert ev('s.mainRecovery.countries.join()') == 'DE'
        nav('settings')
        cat(0)
        loc('.simple-open').click()
        loc('.simple-choice button').last.click()
        frame('manual')
        loc('.simple-setup button.soft').click()
        assert last('setSimpleMode') is None
        ev('()=>emitState({mainVpnEnabled:false})')
        loc('.simple-open').click()
        assert loc('.simple-setup li').first.inner_text() in (
            'Включить основной VPN и подключаться при входе в Windows',
            'Enable the main VPN and connect at Windows sign-in',
            '启用主 VPN，并在登录 Windows 时连接')
        loc('.simple-setup .primary').click()
        page.get_by_test_id('simple-home').wait_for()
        assert last('setSimpleMode') == dict(enabled=True, express=True)
        frame('simple')
        ev("""()=>emitState({mainConfirmed:false,mainBlocked:true,
          routeHealth:[{group:'MAIN-VPN',state:'empty',restricted:true}]})""")
        loc('.simple-home button.soft').nth(1).wait_for()
        frame('recovering')
        assert loc('.simple-home').inner_text().count(loc('.simple-home h1').inner_text()) == 1
        loc('.simple-home button.soft').first.click()
        assert ev("()=>calls.filter(x=>x.action==='retryRoutes').length") == 1
        ev("""()=>emitState({waitingForNetwork:true,coreRunning:false,mainBlocked:false,routeHealth:[]})""")
        loc('.simple-home button.soft').nth(1).wait_for()
        frame('offline')
        offline = loc('.simple-home h1').inner_text()
        loc('.simple-home button.soft').first.click()
        assert ev("()=>calls.filter(x=>x.action==='retryRoutes').length") == 2
        loc('.simple-home button.primary').click()
        page.wait_for_function('()=>!s.waitingForNetwork')
        assert ev("()=>calls.filter(x=>x.action==='stopCore').length") == 1
        assert loc('.simple-home h1').inner_text() != offline
        loc('.simple-home button.soft').last.click()
        nav('settings')
        cat(0)
        loc('.simple-open').click()
        loc('.simple-choice button').last.click()
        loc('.simple-setup .recovery-edit input').first.uncheck()
        loc('.simple-setup .primary').click()
        page.get_by_test_id('simple-home').wait_for()
        assert last('setSimpleMode')['recovery'] == dict(enabled=False, restricted=True, countries=['DE'])
        ev("""()=>emitState({mainConfirmed:true,mainBlocked:false,coreRunning:true,
          routeHealth:[{group:'MAIN-VPN',state:'verified',restricted:true}]})""")
        loc('.simple-home button.soft').last.click()
        nav('settings')
        cat(2)
        wizard = page.get_by_test_id('vps-wizard')
        for action in ['cancel', 'save']:
            page.get_by_test_id('vps-open').click()
            wizard.locator('input').first.fill('192.0.2.21')
            wizard.locator('input[placeholder=RU]').fill('de')
            assert wizard.locator('.primary').is_disabled()
            wizard.locator('input[type=checkbox]').check()
            wizard.locator('.primary').click()
            key = wizard.locator('code').inner_text()
            wizard.locator('input').first.fill(key[:-1]+'B')
            assert not wizard.locator('[type=password]').count()
            assert wizard.locator('.primary').is_disabled()
            wizard.locator('input').first.fill(key)
            wizard.locator('input[type=password]').fill('fixture-only')
            wizard.locator('.primary').click()
            wizard.get_by_text('192.0.2.21 · Debian 12 x64').wait_for()
            assert 'fixture-only' not in ev('JSON.stringify(__hostSession)')
            wizard.locator('.primary').click()
            wizard.locator('.vps-protocol').first.wait_for()
            assert wizard.locator('.vps-protocol .tool-ok').count() == 2
            frame('personal-'+action)
            wizard.locator('.primary' if action == 'save' else '.soft').click()
            assert last('personalServer')['action'] == action
            if wizard.is_visible():
                wizard.locator('button.soft').click()
            wizard.wait_for(state='hidden')
        nav('game')
        loc('.game-servers input').last.check()
        page.get_by_test_id('measure-game').click()
        loc('.game-results button').last.wait_for()
        assert len(last('game')['servers']) == 2
        frame('comparison')
        loc('.game-results button').last.click()
        page.wait_for_function('()=>s.gameServer===s.servers[1].id')
        ev('()=>window.playing=true')
        page.get_by_test_id('measure-game').wait_for(state='hidden')
        assert loc('.game-route button').first.is_disabled()
        frame('match')
        loc('[data-game-tab=history]').click()
        log = (b'SYNTHETIC_PRIVATE_TEXT\n[Networking] Dropped : 4 pkts 0.25%\n[Networking] Ping distribution:\n'
               b'[Networking] 5th 50th 75th 95th 98th\n[Networking] 20ms 42ms 46ms 62ms 91ms\n')
        loc('.game-view input[type=file]').set_input_files(dict(name='console.log',mimeType='text/plain',buffer=log))
        inputs = loc('.game-form input')
        page.wait_for_function("()=>document.querySelector('.game-form input').value==='42'")
        assert [inputs.nth(i).input_value() for i in range(3)] == ['42', '62', '0.25']
        for index, value in enumerate(['4', '25', '0'], start=3):
            inputs.nth(index).fill(value)
        frame('journal')
        page.get_by_test_id('game-record').click()
        assert last('game')['match']['p95Ms'] == 62
        assert 'SYNTHETIC_PRIVATE_TEXT' not in ev('JSON.stringify(window.calls)')
        assert loc('.game-view summary').inner_text().endswith('1')
        loc('[data-game-tab=price]').click()
        inputs = loc('.game-prices input')
        assert loc('.game-cost').count() == 0
        inputs.nth(0).fill('300')
        inputs.nth(2).fill('1000')
        assert ''.join(c for c in loc('.game-cost strong').nth(1).inner_text() if c.isdigit()) == '30000'
        loc('.game-view input[type=checkbox]').check()
        totals = loc('.game-cost strong').all_text_contents()
        assert [''.join(c for c in value if c.isdigit()) for value in totals] == ['30000','000','100000','70000']
        frame('prices')
        inputs.nth(1).fill('200.1')
        inputs.nth(2).fill('500')
        inputs.nth(3).fill('0.1')
        assert ev("()=>document.querySelector('.game-cost p:last-child strong').textContent.replace(/[^0-9]/g,'')==='000'")
        inputs.nth(1).fill('-1')
        assert loc('.game-cost').count() == 0
        inputs.nth(1).fill('')
        assert loc('.game-cost').count() == 0
        print(lang, 'OK')
    except Exception:
        page.screenshot(path=frames/f'{lang}-failure.png')
        if errors:
            print(errors)
        raise
    finally:
        page.close()


if __name__ == '__main__':
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for language in ('ru', 'en', 'zh-CN'):
            run(browser, language)
        browser.close()
