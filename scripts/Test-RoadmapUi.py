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
  const summary={...s.subscription,title:'North'};
  s.language=navigator.language;
  s.firstRun=true;
  s.servers=[];s.subscriptions=[];
  s.coreRunning=false;s.mainVpnEnabled=false;
  s.subscription={nodeCount:0,hasSource:false,loaded:false};
  s.zapret={state:'serviceFailed', installed:false, available:true, preference:0, running:0, conflicts:2, revision:1};
  window.s=s;
  window.emitHost=(event,data)=>handle({data:{type:'event',event,data}});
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
          if(payload.action==='status' && window.holdStatus){
            window.finishStatus=()=>{window.holdStatus=false; send(s)};
            return;
          }
          if(payload.action==='status' && window.serviceReady && z.state!=='installing')z.state=z.installed?'ready':'off';
          if(payload.action==='install' && window.holdZapret) {
            z.state='installing';
            emitState({zapret:z});
            window.finishZapret=(state)=>{
              window.holdZapret=false;
              window.finishZapret=null;
              Object.assign(s.zapret,{state,installed:state==='ready'});
              send(s);
            };
            return;
          }
          if(payload.action==='cancel' && window.finishZapret)window.finishZapret('cancelled');
          if(payload.action==='install')Object.assign(z,{state:'ready',installed:true});
          if(payload.action==='auto'){
            if(!payload.confirmDirect || payload.mode!==1)throw Error('direct consent');
            Object.assign(z,{state:'running',running:1,preference:1});
          }
          if(payload.action==='test') z.videoReachable=true;
          if(payload.action==='disable')Object.assign(z,{state:'ready',running:0,preference:0,pendingAction:null});
          return send(s);
        }
        case 'setMainRecovery':s.mainRecovery=payload;return send(s);
        case 'pingServer': {
          const reply=()=>send({name:payload.name,pingMs:window.latency});
          if (window.holdPing) window.replyToPing=reply;
          else reply();
          return;
        }
        case 'chooseExecutable':return send('C:\\Apps\\Discord.exe');
        case 'saveTunnel':
          if(payload.id==='sleeping'){
            if(window.holdSave) {
              window.rejectSave=()=>handle({data:{type:'response',id,ok:false,error:'Route unavailable'}});
              return;
            }
            const {confirmDirect,...saved}=payload;
            s.tunnels=[saved];
          }
          return send(s);
        case 'retryRoutes':return send(s);
        case 'startCore':
          if(!window.holdStart){s.coreRunning=true;return send(s);}
          const sequence=(s.sequence||0)+1;
          emitState({sequence,starting:true});
          window.completeStart=()=>send({...s,sequence:sequence+1,starting:false,coreRunning:true});
          return;
        case 'stopCore':
          if(s.starting) s.sequence+=2;
          s.starting=false;s.waitingForNetwork=false;s.coreRunning=false;return send(s);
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
            case 'install':
              if(window.pauseVps){window.finishVps=()=>send({state:'cancelled'});return;}
              handle({data:{type:'event',event:'vpsTesting',data:true}});
              return send({state:'preview',token,count:1,serviceMb:37,tcp:true,tcpUdp:true,quic:false,quicUdp:false});
            case 'save':return send({state:'saved',serverId:'demoVps',count:1,tcp:true,tcpUdp:true});
            case 'cancel':return send({state:'cancelled'});
          }
          throw Error('unexpected deployment action');
        }
        case 'startPingRun':{
          const results=payload.names.map((name,i)=>({name,pingMs:s.servers.find(n=>n.id===name)?.pingMs||32+i*40}));
          send(payload.runId);
          if(window.holdGamePing){
            window.finishGamePing=()=>{window.holdGamePing=false;
              emitHost('pingRunFinished',{runId:payload.runId,phase:'finished',sequence:1,total:1,done:1,
                answered:1,results:[{name:payload.names[0],pingMs:17}],active:[]})};
            return;
          }
          setTimeout(()=>handle({data:{type:'event',event:'pingRunFinished',data:{
            runId:payload.runId,phase:'finished',sequence:1,total:results.length,done:results.length,
            answered:results.length,results,active:[]}}}),50);
          return;
        }
        case 'game':{
          const status={eligible:s.servers.map(n=>n.id),primary:s.servers[0].id,
            cs2:true,discord:true,playing:window.playing,voice:window.playing,
            gameBytes:window.playing?560000:0,voiceBytes:window.playing?120000:0,
            route:window.playing?s.gameServer:undefined};
          switch(payload.action){
            case 'status':return send({state:'ready',status});
            case 'manual':
            case 'auto':
              if(window.playing)throw Error('locked');
              emitState({gameServer:payload.server||status.eligible[0],gameRegion:payload.region||null});
              return send({state:'applied',status});
            case 'reset':emitState({gameServer:null,gameRegion:null});return send({state:'reset',status});
            case 'cancel':return send({state:'cancelled'});
          }
          throw Error('unexpected game action');
        }
"""
mock = (base['mock'].replace("  window.s=s;", setup)
        .replace("case 'manageSubscription':{", """case 'manageSubscription':{
          if (payload.action==='refresh' && window.holdRefresh) {
            window.finishRefresh=(ok=true)=>{
              window.finishRefresh=null;
              if (!ok) return handle({data:{type:'response',id,ok:false,error:'Subscription unavailable'}});
              send(s);
            };
            return;
          }""")
        .replace('accent:"amethyst"', 'accent:"sunset"')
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
        notice = loc('[data-maintenance-offer]')
        if notice.count():
            box = notice.bounding_box()
            assert box['width'] >= 780 and box['height'] < 150, box
            assert notice.evaluate("e=>e.scrollWidth<=e.clientWidth+1&&e.scrollHeight<=e.clientHeight+1")
            for button in notice.locator('button').all():
                assert button.evaluate("""el=>{
                    const box=el.getBoundingClientRect();
                    return el.contains(document.elementFromPoint(box.x+box.width/2, box.y+box.height/2));
                }""")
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
        assert loc('[data-settings-cat="5"]').get_attribute('aria-current') == 'page'
        assert page.get_by_test_id('zapret-toggle').get_attribute('aria-expanded') == 'true'
        retry = page.get_by_test_id('zapret-retry')
        retry.wait_for()
        assert last('zapret') == {'action':'status','mode':0,'confirmDirect':False}
        assert not zap.locator('.primary').count()
        assert retry.bounding_box()['height'] <= 31
        retry.scroll_into_view_if_needed()
        frame('zapret-retry')
        ev('()=>window.serviceReady=true')
        retry.click()
        install = zap.locator('button.primary')
        install.wait_for()
        assert last('zapret')['action'] == 'status' and not ev('()=>s.zapret.installed')
        assert install.bounding_box()['height'] <= 31
        install.scroll_into_view_if_needed()
        frame('zapret-install')
        # A download can outlive the disclosure. Never offer a second install
        # or lose its cancel action when the user returns.
        ev('()=>window.holdZapret=true')
        install.click()
        cancel = page.get_by_test_id('zapret-cancel')
        cancel.wait_for()
        assert zap.get_attribute('aria-busy') == 'true' and not install.count()
        assert cancel.bounding_box()['height'] <= 31
        toggle = page.get_by_test_id('zapret-toggle')
        toggle.click()
        zap.wait_for(state='detached')
        toggle.click()
        cancel.wait_for()
        assert not install.count()
        cancel.scroll_into_view_if_needed()
        frame('zapret-loading')
        cancel.click()
        install.wait_for()
        assert last('zapret')['action']=='cancel' and not ev('()=>s.zapret.installed')
        ev('()=>window.holdZapret=true')
        install.click()
        cancel.wait_for()
        ev("()=>window.finishZapret('downloadFailed')")
        install.wait_for()
        assert 'GitHub' in zap.get_by_role('status').inner_text()
        frame('zapret-download-error')
        install.click()
        zap.locator('[data-locked=true]').wait_for()
        assert last('zapret')['action'] == 'install'
        assert zap.locator('[data-locked=true]').inner_text().startswith('Discord')
        assert not zap.locator('[data-locked=true] input').count()
        assert zap.locator('.primary').is_disabled()
        ev("()=>emitState({zapret:{...s.zapret,conflicts:3}})")
        zap.locator('[data-locked=true]').nth(1).wait_for()
        assert zap.locator('[data-locked=true]').count() == 2
        assert not zap.locator('.primary').count()
        assert page.get_by_test_id('zapret-tunnels').is_visible()
        frame('zapret-locked')
        ev("()=>emitState({zapret:{...s.zapret,conflicts:2}})")
        zap.locator('[data-locked=true]').nth(1).wait_for(state='detached')
        zap.get_by_role('checkbox', name='YouTube').check()
        frame('zapret')
        zap.locator('.primary').click()
        allow = page.get_by_test_id('zapret-allow')
        allow.wait_for()
        assert 'YouTube' in zap.locator('dialog').inner_text() and 'Discord' not in zap.locator('dialog').inner_text()
        assert last('zapret')['action'] == 'install'
        page.keyboard.press('Escape')
        allow.wait_for(state='detached')
        assert last('zapret')['action'] == 'install'
        zap.locator('.primary').click()
        allow.click()
        zap.locator('.tool-ok').wait_for()
        assert last('zapret')['mode'] == 1
        page.get_by_test_id('zapret-test').click()
        assert last('zapret')['action'] == 'test'
        # Reopen while a status reply is delayed. The fold must measure the
        # actual controls, even when the alternate strategy is selected.
        toggle.click()
        zap.wait_for(state='detached')
        # A cold inventory replaces a short checking row with a tall picker.
        # The visible height must pass through intermediate values.
        ev("""()=>{window.holdStatus=true;
            emitState({zapret:{...s.zapret,state:'off',running:0,preference:0,installed:false}})}""")
        toggle.click()
        page.wait_for_function("()=>typeof window.finishStatus==='function'")
        page.wait_for_timeout(330)
        sizes = zap.evaluate("""async el=>{
            const fold=el.closest('.settings-fold')
            const sizes=[]
            const sample=()=>sizes.push(fold.getBoundingClientRect().height)
            sample()
            Object.assign(s.zapret,{state:'running',running:5,preference:5,installed:true})
            finishStatus()
            window.finishStatus=null
            const until=performance.now()+450
            while(performance.now()<until){await new Promise(requestAnimationFrame);sample()}
            return sizes
        }""")
        assert any(sizes[0]+1 < h < sizes[-1]-1 for h in sizes), (lang, sizes)
        toggle.click()
        zap.wait_for(state='detached')
        ev("()=>window.holdStatus=true")
        toggle.click()
        page.wait_for_function("()=>typeof window.finishStatus==='function'")
        page.wait_for_timeout(330)
        height = zap.bounding_box()['height']
        assert zap.evaluate("el=>el.inert")
        ev("()=>window.finishStatus()")
        page.wait_for_function("()=>!document.querySelector('[data-testid=zapret-panel]').inert")
        zap.locator('.zap-service').first.wait_for()
        page.wait_for_timeout(100)
        final = zap.bounding_box()['height']
        assert abs(final-height) < 1, (lang, height, final)
        assert not zap.locator('button.primary').count()
        assert zap.get_by_role('checkbox', name='YouTube').is_checked()
        zap.scroll_into_view_if_needed()
        frame('zapret-reopened')
        ev('()=>emitState({coreRunning:true,mainVpnEnabled:true,mainConfirmed:true,mainBlocked:false,mainDirect:false,chromeCompatibilityEnabled:false})')
        page.get_by_test_id('zapret-chrome').wait_for()
        zap.locator('summary').click()
        vpn = page.get_by_test_id('zapret-vpn')
        active = vpn.inner_text()
        ev('()=>emitState({mainConfirmed:false})')
        page.wait_for_function("args=>document.querySelector('[data-testid=zapret-vpn]').textContent!==args", arg=active)
        pending = vpn.inner_text()
        ev('()=>emitState({mainBlocked:true})')
        page.wait_for_function("args=>!args.includes(document.querySelector('[data-testid=zapret-vpn]').textContent)", arg=[active,pending])
        ev('()=>emitState({chromeCompatibilityEnabled:true,mainConfirmed:true,mainBlocked:false})')
        page.get_by_test_id('zapret-chrome').wait_for(state='hidden')
        ev('()=>emitState({zapret:{...s.zapret,videoReachable:false}})')
        zap.locator('.zap-service .danger').wait_for()
        assert not zap.locator('.tool-ok').count()
        ev("()=>emitState({zapret:{...s.zapret,state:'filesBusy',running:0,pendingAction:'disable'}})")
        page.get_by_test_id('zapret-disable').click()
        assert last('zapret')['action']=='disable'
        zap.locator('summary').click()
        zap.locator('input[type=file]').set_input_files({
            'name':'oversize.json','mimeType':'application/json','buffer':b' ' * 8193})
        zap.get_by_test_id('zapret-catalog-error').wait_for()
        assert zap.locator('.zap-service').count() == 2 and not zap.get_by_test_id('zapret-retry').count()
        assert last('zapret')['action']=='disable'
        ev('()=>addDemo()')
        nav('dashboard')
        # A recovery click never disables the main VPN. Leaving a working
        # route is a separate, explicit decision.
        def sent(action):
            return ev('name=>calls.filter(c=>c.action===name).length', action)
        # A single active subscription sends its own id, a batch does not.
        # Both top-bar clicks should provide immediate progress and wait for the real result.
        refresh=loc('.refresh-capsule')
        ev('()=>{window.allProfiles=s.subscriptions;window.holdRefresh=true}')
        for count in (1, 2):
            ev('count=>emitState({subscriptions:window.allProfiles.slice(0,count)})', count)
            before=sent('manageSubscription')
            refresh.click()
            page.wait_for_function('()=>!!window.finishRefresh')
            assert refresh.is_disabled() and refresh.get_attribute('aria-busy')=='true'
            assert refresh.locator('[data-spinning]').count()==1
            assert last('manageSubscription').get('id')==(ev('()=>s.subscriptions[0].id') if count==1 else None)
            assert sent('manageSubscription')==before+1
            ev('()=>window.finishRefresh()')
            refresh.locator('.draw-check').wait_for()
            assert refresh.is_enabled() and refresh.get_attribute('aria-busy')=='false'
        refresh.click()
        refresh.locator('[data-spinning]').wait_for()
        ev('()=>window.finishRefresh(false)')
        failure=loc('[data-toast-kind="error"]').filter(has_text='Subscription unavailable')
        failure.wait_for()
        assert refresh.is_enabled() and not refresh.locator('.draw-check,[data-spinning]').count()
        failure.locator('button').click()
        failure.wait_for(state='detached')
        ev('()=>{window.holdRefresh=false;emitState({subscriptions:window.allProfiles})}')
        dial = loc('[data-power]').first
        ev("""()=>emitState({sequence:15,coreRunning:true,activeConnectionMode:'SystemProxy',
          systemProxyActive:false,mainVpnEnabled:true,mainConfirmed:true,
          routeHealth:[{group:'MAIN-VPN',state:'verified'}]})""")
        loc('[data-power=proxyInactive]').wait_for()
        ev("()=>emitHost('telemetry',{sequence:14,systemProxyActive:true,mainConfirmed:true})")
        page.wait_for_timeout(120)
        assert dial.get_attribute('data-power') == 'proxyInactive'
        ev("()=>emitHost('telemetry',{sequence:15,systemProxyActive:true,mainConfirmed:true})")
        loc('[data-power=mainOn]').wait_for()
        ev("""()=>emitState({activeConnectionMode:'Tun',routeHealth:[
            {group:'MAIN-VPN',state:'verified'}, {group:'TUNNEL_chat',state:'failed'}]})""")
        loc('[data-power=partial]').wait_for()
        assert not loc('[data-mode=mainOn]').count()
        frame('partial')
        ev("""()=>emitState({lastError:'Independent failure',foreignVpn:{
            hasConflict:true,summary:'Conflict',activeAdapters:[],activeProcesses:[]}})""")
        loc('.error-box').filter(has_text='Independent failure').wait_for()
        ev("()=>emitState({lastError:null,foreignVpn:{hasConflict:false,summary:'',activeAdapters:[],activeProcesses:[]}})")
        recovery_before = sent('retryRoutes')
        for index, phase in enumerate(('retrying','failed','offline'), 1):
            ev('''phase=>emitState({mainConfirmed:false,mainBlocked:false,
                 routeHealth:[{group:'MAIN-VPN',state:phase,restricted:true}]})''', phase)
            dial.press('Enter')
            assert sent('retryRoutes') == recovery_before + index, phase
            assert not sent('toggleMainVpn') and not sent('stopCore') and ev('s.mainVpnEnabled')
        ev('''()=>emitState({routeHealth:[{group:'MAIN-VPN',state:'checking',restricted:true}]})''')
        ev("()=>emitState({guardEnabled:true,guardState:'connected'})")
        dial.click()
        loc('dialog[open]').wait_for()
        assert {'ru':'Интернет будет заблокирован','en':'will be blocked','zh-CN':'网络连接会被拦截'}[lang] in loc('dialog[open]').inner_text()
        page.keyboard.press('Escape')
        loc('dialog[open]').wait_for(state='detached')
        ev("()=>emitState({guardEnabled:false,guardState:'disabled'})")
        dial.click()
        loc('dialog[open]').wait_for()
        assert 'IP' in loc('dialog[open]').inner_text()
        page.keyboard.press('Escape')
        loc('dialog[open]').wait_for(state='detached')
        assert not sent('toggleMainVpn') and not sent('stopCore')
        ev('''()=>emitState({routeHealth:[{group:'MAIN-VPN',state:'empty',restricted:true}]})''')
        dial.click()
        assert not sent('toggleMainVpn') and not sent('stopCore')
        assert loc('input:focus').count()==1
        ev('()=>addDemo()')
        dial.click()
        loc('dialog[open]').wait_for()
        assert loc('dialog[open]').inner_text().count('IP')==1
        assert not sent('toggleMainVpn') and not sent('stopCore')
        frame('confirm-tunnels')
        page.keyboard.press('Escape')
        loc('dialog[open]').wait_for(state='detached')
        assert not sent('toggleMainVpn') and ev('s.mainVpnEnabled')
        ev('''()=>{window.autoBeforeLock=s.autostartEnabled;
                emitState({autostartEnabled:true,guardEnabled:true,guardState:'connected'})}''')
        dial.click()
        loc('dialog[open]').wait_for()
        assert 'Windows' in loc('dialog[open]').inner_text()
        assert 'VPN' in loc('dialog[open]').inner_text()
        if lang=='ru':
            assert 'вручную' in loc('dialog[open]').inner_text()
        frame('confirm-lock')
        ev('()=>emitState({guardEnabled:false,guardState:"off",autostartEnabled:window.autoBeforeLock})')
        loc('dialog[open]').wait_for(state='detached')
        assert not sent('toggleMainVpn')
        retry_before = sent('retryRoutes')
        offer = loc('[data-maintenance-offer]')
        server = loc('[data-server-row]').first
        name_x = server.locator('.server-name').bounding_box()['x']
        ev("()=>{ s.servers[0].isLte=true; s.servers[0].lteMultiplier='x2'; s.servers[0].requiresHop=true; emitState({servers:s.servers}) }")
        details = loc('.server-type[title*="LTE x2"]').first
        details.wait_for()
        assert 'LTE x2' in details.get_attribute('aria-label')
        assert 'LTE' not in details.inner_text()
        assert not loc('[data-metered-exit]').count()
        assert abs(details.locator('..').bounding_box()['x'] - name_x) < 1
        assert not loc('[data-metered-permission]').count()
        frame('paid-hop')
        nav('settings')
        cat(5)
        page.get_by_test_id('network-toggle').click()
        assert loc('[data-metered-permission]').inner_text()
        nav('dashboard')
        ev('()=>{s.servers[0].isLte=false;s.servers[0].lteMultiplier=null;s.servers[0].requiresHop=false;emitState({servers:s.servers})}')
        details.wait_for(state='detached')
        assert not offer.count()
        ev("()=>emitState({offerAppMaintenance:true,appMaintenance:'manual'})")
        offer.wait_for()
        frame('update-offer')
        offer.locator('button').first.press('Enter')
        loc('[data-maintenance]').wait_for()
        loc('[data-maintenance]').click()
        assert loc('[data-mode=manual]').get_attribute('aria-pressed') == 'true'
        assert not offer.count() and not last('setAppMaintenance')
        assert ev("!calls.some(c=>['checkAppUpdate','downloadAppUpdate'].includes(c.action))")
        loc('[data-mode=prepare]').click()
        assert last('setAppMaintenance') == {'mode':'prepare'}
        nav('dashboard')
        assert last('setAppMaintenance') == {'mode':'prepare'} and not offer.count()

        ev('''()=>{window.pin=s.mainPinnedServer;s.servers[0].requiresHop=true;
           emitState({mainPinnedServer:s.servers[0].id||s.servers[0].name})}''')
        loc('.main-recovery input:disabled').wait_for()
        ev('()=>{s.servers[0].requiresHop=false;emitState({mainPinnedServer:window.pin})}')
        # A missing managed pin could have been a required two-hop route.
        # Do not offer automatic replacement until that identity is resolved.
        ev('''()=>emitState({mainPinnedServer:'cvpn-'+s.subscriptions[0].id+'-'+'1'.repeat(24)})''')
        loc('.main-recovery small').wait_for()
        assert loc('.main-recovery input').is_disabled()
        assert not loc('.main-recovery > button').count()
        frame('unavailable-pin')
        ev('()=>emitState({mainPinnedServer:window.pin})')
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
        # Switching the main exit from the tray invalidates this editor.
        ev('()=>emitState({mainPinnedServer:s.servers[1].id})')
        loc('.recovery-edit').wait_for(state='hidden')
        assert ev("()=>calls.filter(x=>x.action==='setMainRecovery').length")==1
        ev('''()=>{s.servers[0].requiresHop=false;emitState({mainPinnedServer:window.pin,hasMoscowServers:true})}''')
        nav('tunnels')
        # A disabled rule has no live selector. The selected server can still be measured.
        ev('''()=>{window.originalRules=structuredClone(s.tunnels);
          window.latency=64;
          emitState({tunnels:[{...s.tunnels[0],id:'sleeping',name:'Chrome',enabled:false,isHidden:false,icon:'globe',
            processes:['chrome.exe'],domains:[],ipCidrs:[],processPaths:[],alwaysOn:true,killSwitch:true,
            routeMode:'PinnedServer',targetKey:s.servers[0].id}]})}''')
        card=loc('[data-tunnel-card="sleeping"]')
        card.locator('button.ping-neutral').click()
        card.locator('button.ping-good').filter(has_text='64').wait_for()
        assert last('pingServer')['name']==ev('()=>s.servers[0].id')
        assert not ev('()=>s.tunnels[0].enabled')
        frame('tunnel-ping-off')
        ev('()=>{window.holdPing=true;window.latency=77}')
        card.locator('button.ping-good').click()
        page.wait_for_function('()=>!!window.replyToPing')
        ev('''()=>{window.holdPing=false;emitState({tunnels:[{...s.tunnels[0],targetKey:s.servers[1].id}]});
          window.replyToPing()}''')
        card.locator('button.ping-good').filter(has_text='77').wait_for(state='hidden')
        ev('()=>window.latency=null')
        card.locator('button[class*="ping-"]').first.click()
        card.locator('button.ping-neutral').filter(has_text={'ru':'Нет ответа','en':'No reply','zh-CN':'无响应'}[lang]).wait_for()
        assert last('pingServer')['name']==ev('()=>s.servers[1].id')
        # The card's own picker commits just the pinned exit. Editing a rule remains a separate action.
        ev('()=>emitState({mainVpnEnabled:true,tunnels:[{...s.tunnels[0],enabled:true}]})')
        picker=card.locator('.quick-route button[aria-expanded]')
        picker.click()
        card.locator('.server-menu button').first.click()
        page.wait_for_function("()=>calls.some(c=>c.action==='saveTunnel'&&c.payload.id==='sleeping')")
        assert not loc('#tunnel-edit').count()
        saved=last('saveTunnel')
        assert saved['targetKey']==ev('()=>s.servers[0].id') and saved['enabled'] and saved['killSwitch']
        assert saved['alwaysOn'] and not saved['confirmDirect'] and saved['processes']==['chrome.exe']
        picker.filter(has_text='Berlin · North').wait_for()
        picker.click()
        card.locator('.server-menu button').first.click()
        assert ev("()=>calls.filter(c=>c.action==='saveTunnel'&&c.payload.id==='sleeping').length")==1
        assert not loc('#tunnel-edit').count()
        frame('tunnel-instant')
        # A failed switch leaves the previous route intact. No second choice while saving.
        ev('()=>window.holdSave=true')
        picker.click()
        card.locator('.server-menu button').nth(1).click()
        page.wait_for_function('()=>!!window.rejectSave')
        assert picker.is_disabled() and picker.get_attribute('aria-busy')=='true'
        assert last('saveTunnel')['targetKey']==ev('()=>s.servers[1].id')
        ev('()=>{window.holdSave=false;window.rejectSave()}')
        refusal = loc('[data-toast-kind="error"]').filter(has_text='Route unavailable')
        refusal.wait_for()
        assert not picker.is_disabled() and 'Berlin · North' in picker.inner_text()
        assert not loc('#tunnel-edit').count()
        refusal.locator('button').click()
        refusal.wait_for(state='detached')
        # Changing a pinned exit must not silently approve direct traffic with the main VPN off.
        ev('()=>emitState({mainVpnEnabled:false,tunnels:[{...s.tunnels[0],alwaysOn:false}]})')
        picker.click()
        card.locator('.server-menu button').nth(1).click()
        loc('#tunnel-edit').wait_for()
        assert ev("()=>calls.filter(c=>c.action==='saveTunnel'&&c.payload.id==='sleeping').length")==2
        page.keyboard.press('Escape')
        loc('#tunnel-edit').wait_for(state='hidden')
        # A fresh manual result for an automatic group supersedes its older aggregate.
        ev('''()=>{window.latency=38;emitState({mainVpnEnabled:true,
          tunnelStatuses:{...s.tunnelStatuses,sleeping:{tunnelId:'sleeping',effectiveTarget:'Germany',pingMs:82}},
          tunnels:[{...s.tunnels[0],routeMode:'CountryAuto',targetKey:'DE'}]})}''')
        card.locator('button[class*="ping-"]').filter(has_text='82').click()
        card.locator('button.ping-good').filter(has_text='38').wait_for()
        assert last('pingServer')['name']=='COUNTRY_DE'
        ev('()=>window.latency=null')
        card.locator('button.ping-good').click()
        card.locator('button.ping-neutral').filter(has_text={'ru':'Нет ответа','en':'No reply','zh-CN':'无响应'}[lang]).wait_for()
        ev('()=>emitState({tunnelStatuses:{...s.tunnelStatuses,sleeping:{...s.tunnelStatuses.sleeping,pingMs:92}}})')
        card.locator('button[class*="ping-"]').filter(has_text='92').wait_for()
        ev('''()=>{s.servers[0].requiresHop=true;
          emitState({servers:s.servers,tunnels:[{...s.tunnels[0],id:'required',enabled:true,isHidden:false,
          routeMode:'PinnedServer',targetKey:s.servers[0].id||s.servers[0].name,alwaysOn:false,killSwitch:false}]})}''')
        linked=loc('[data-tunnel-card="required"]')
        linked.locator('button.icon-btn[aria-expanded]').last.click()
        lock=linked.locator('button').filter(has_text='Kill-Switch')
        lock.wait_for()
        assert lock.is_disabled() and lock.locator('xpath=following-sibling::button[1]').is_disabled()
        frame('required-hop')
        ev("()=>{s.servers[0].requiresHop=false;emitState({tunnels:window.originalRules,servers:s.servers})}")
        loc('button[data-priority-toggle] + button').click()
        assert loc('button[form=tunnel-edit]').is_disabled()
        loc('#tunnel-edit [data-choose-exe]').click()
        assert loc('[data-rule-name]').get_attribute('placeholder')=='Discord'
        mode = loc('#tunnel-edit select').first
        assert mode.input_value()=='MainVpn'
        ev('()=>emitState({mainVpnEnabled:false})')
        loc('.route-consent input').wait_for()
        assert loc('button[form=tunnel-edit]').is_disabled()
        loc('.route-consent input').check()
        assert loc('footer [data-main-off-direct]').inner_text()
        frame('off-consent')
        ev('()=>emitState({mainVpnEnabled:true})')
        loc('.route-consent input').wait_for(state='detached')
        ev('()=>emitState({mainVpnEnabled:false})')
        assert not loc('.route-consent input').is_checked()
        ev('()=>emitState({mainVpnEnabled:true})')
        loc('.route-consent input').wait_for(state='detached')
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
        assert rule['icon']=='message' and rule['name']=='Discord'
        assert rule['processPaths']==[r'C:\Apps\Discord.exe'] and not rule['processes']
        assert rule['recovery']['enabled'] and not rule['recovery']['restricted']
        assert ev('s.mainRecovery.countries.join()') == 'DE'

        # A country rule for one executable needs its own source even if the
        # main VPN already uses the same country and has a verified exit.
        loc('button[data-priority-toggle] + button').click()
        loc('#tunnel-edit [data-choose-exe]').click()
        mode.select_option('CountryAuto')
        loc('#tunnel-edit select').nth(1).select_option('DE')
        save = loc('button[form=tunnel-edit]')
        assert save.is_disabled()
        recovery = loc('.recovery-edit')
        recovery.locator('input').first.check()
        recovery.locator('select').select_option('strict')
        loc('.recovery-countries input').first.check()
        assert save.is_disabled()
        recovery.locator('label').filter(has_text='North').locator('input').check()
        loc('button[form=tunnel-edit]:enabled').wait_for()
        recovery.scroll_into_view_if_needed()
        frame('discord-germany')
        save.click()
        loc('#tunnel-edit').wait_for(state='hidden')
        germany = last('saveTunnel')
        assert germany['routeMode']=='CountryAuto' and germany['targetKey']=='DE'
        assert germany['processPaths']==[r'C:\Apps\Discord.exe'] and not germany['processes']
        assert germany['recovery']==dict(enabled=True, restricted=True, countries=['DE'],
                                        profileIds=ev('[s.subscriptions[0].id]'))
        assert ev("s.mainRecovery.countries.join() === 'DE' && !s.mainRecovery.profileIds")
        nav('settings')
        cat(0)
        view = loc('[data-testid=view-setting] [role=switch]')
        assert view.is_checked()
        frame('manual')
        ev('()=>emitState({mainVpnEnabled:false})')
        view.click()
        loc('[data-testid=simple-back]').click()
        page.get_by_test_id('simple-home').wait_for()
        assert last('setSimpleMode') == dict(enabled=True)
        assert not ev('s.mainVpnEnabled')
        assert ev("s.mainRecovery.countries.join()") == 'DE'
        ev('''()=>{window.previousTunnels=structuredClone(s.tunnels);window.previousTargets=structuredClone(s.tunnelStatuses);
            window.startupBefore=s.autostartEnabled;
            emitState({autostartEnabled:true,
              tunnels:[{...s.tunnels[0],id:'voice',enabled:true,name:'Voice',routeMode:'CountryAuto',alwaysOn:false},
                {...s.tunnels[0],id:'fixed',enabled:true,name:'Fixed',routeMode:'PinnedServer',alwaysOn:false}],
              tunnelStatuses:{voice:{isDirect:true},fixed:{isDirect:false}}})}''')
        loc('.simple-rules summary').click()
        assert loc('.simple-rules [data-rule-direct]').count()==1
        assert 'Voice' in loc('.simple-rules [data-rule-direct]').inner_text()
        assert loc('.simple-home [data-enable-main]').count() == 1
        assert loc('.simple-home [data-next-tunnels]').count() == 1
        loc('.simple-home [data-stop-tunnels]').click()
        loc('dialog[open]').wait_for()
        page.keyboard.press('Escape')
        loc('dialog[open]').wait_for(state='detached')
        assert ev('s.coreRunning && !s.mainVpnEnabled')
        frame('tunnels-only')
        loc('.simple-rules summary').click()
        ev('''()=>emitState({mainVpnEnabled:true,autostartEnabled:window.startupBefore,
             tunnels:window.previousTunnels,tunnelStatuses:window.previousTargets})''')
        loc('.simple-emblem[data-connected=true]').wait_for()
        frame('simple')
        ev("()=>emitState({offerAppMaintenance:true,appMaintenance:'manual',mainBlocked:true,mainConfirmed:false})")
        loc('.simple-emblem[data-connected=false]').wait_for()
        assert not offer.count()
        ev('()=>emitState({mainBlocked:false,mainConfirmed:true})')
        offer.wait_for()
        frame('update-offer-simple')
        assert loc('.simple-home > div > button.primary').evaluate('e=>e.getBoundingClientRect().bottom<=innerHeight')
        offer.locator('button').last.press('Enter')
        offer.wait_for(state='detached')
        assert last('setAppMaintenance') == {'mode':'manual'}
        assert ev("!calls.some(c=>['checkAppUpdate','downloadAppUpdate'].includes(c.action))")

        # One source remains after the original is removed. Repair must require
        # an explicit choice and remain accessible with automatic failover off.
        ev('''()=>{window.initialScope=structuredClone(s);
          emitState({mainSelectionMode:'CountryAuto',mainPinnedServer:null,activeMainNode:'REJECT',
            mainBlocked:true, mainConfirmed:false, servers:[s.servers[1]], subscriptions:[s.subscriptions[1]],
            routeHealth:[{group:'MAIN-VPN',state:'empty'}],
            mainRecovery:{enabled:false,restricted:false,countries:[],profileIds:[s.subscriptions[0].id]}})}''')
        page.locator('.simple-home button.primary').click()
        page.get_by_test_id('expiry-reminders').wait_for()
        loc('.main-recovery > button').click()
        sources = loc('.recovery-edit fieldset input')
        assert sources.count() == 2 and not sources.first.is_checked() and sources.last.is_checked()
        frame('removed-profile')
        # A ping/state refresh must never count as user consent to save an unchanged policy.
        ev('()=>emitState({mainRecovery:structuredClone(s.mainRecovery)})')
        page.wait_for_timeout(160)
        assert loc('dialog .primary').is_disabled()
        sources.last.uncheck()
        assert loc('dialog .primary').is_disabled()
        sources.first.check()
        assert sources.count() == 1 and sources.first.is_checked()
        loc('dialog .primary').click()
        assert last('setMainRecovery') == dict(enabled=False,restricted=False,countries=[],
            profileIds=[ev('s.subscriptions[0].id')])
        assert not loc('.main-recovery input').is_checked()
        # No active leaf while the selected country is using a group.
        # Disabling the sole authorised profile still needs explicit warning.
        ev('''()=>emitState({activeMainNode:'COUNTRY_DE',
            tunnels:[{...initialScope.tunnels[0],name:'Voice',id:'voice',enabled:true,routeMode:'CountryAuto',
            targetKey:'DE',recovery:s.mainRecovery}]})''')
        before=ev("()=>calls.filter(x=>x.action==='manageSubscription').length")
        loc('.profile-card .profile-heading [role=switch]').first.click()
        loc('dialog button.danger').wait_for()
        assert 'Voice' in loc('dialog').inner_text() and loc('dialog .warn-text').count()==1
        assert ev("()=>calls.filter(x=>x.action==='manageSubscription').length")==before
        frame('disable-source')
        loc('dialog button.soft').first.click()
        ev('()=>emitState(window.initialScope)')
        page.get_by_test_id('simple-back').click()
        loc('.simple-emblem[data-connected=true]').wait_for()
        # Exit verification alone does not establish that locked Guard allows traffic.
        ev("()=>emitState({guardEnabled:true,guardState:'checking'})")
        loc('.simple-emblem[data-connected=false]').wait_for()
        checking = loc('.simple-home h1').inner_text()
        for guard in ['locked', 'error']:
            ev('g=>emitState({guardState:g})',guard)
            page.wait_for_timeout(150)
            assert loc('.simple-home h1').inner_text() != checking, guard
            assert not loc('.simple-home [data-connected=true]').count()
            assert loc('.simple-home [data-guard-reason]').inner_text()
            frame('guard-'+guard)
            page.locator('.simple-home button.primary').click()
            page.wait_for_function("() => document.activeElement?.id==='guard-card'")
            assert ev("() => document.querySelector('#guard-card').getBoundingClientRect().top<innerHeight-60")
            assert not last('setGuard')
            page.get_by_test_id('simple-back').click()
            loc('.simple-home').wait_for()
        ev("""()=>{window.savedDemo=structuredClone(s);
            emitState({guardEnabled:false,guardState:'off',tunnels:[],ruDirect:null,adBlock:null,
              providerRulesEnabled:false,gameServer:null,geminiCalibration:{enabled:true},
              faceitMoscowWhitelistEnabled:true,zapret:{...s.zapret,running:1}})}""")
        loc('.simple-rules summary').click()
        text=loc('.simple-rules').inner_text()
        assert 'Gemini' in text and 'FACEIT' in text and 'zapret' in text
        frame('exceptions')
        activeRules=loc('.simple-rules summary').inner_text()
        ev('()=>emitState({...window.savedDemo,guardEnabled:false,guardState:"off"})')
        loc('.simple-emblem[data-connected=true]').wait_for()
        loc('.simple-home [data-help]').click()
        help=loc('[data-site-help]')
        box=help.locator('input').first
        box.fill('blocked.example')
        help.locator('[data-adjust]').click()
        help.locator('[data-destination]').select_option(':Direct')
        help.locator('[data-impact]').wait_for()
        assert help.locator('button.primary').is_disabled()
        box.fill('https://www.work.example/account?item=not-for-ipc')
        help.locator('[data-adjust]').click()
        help.locator('[data-destination]').select_option(':Direct')
        help.locator('.route-consent input').wait_for()
        assert help.locator('button.primary').is_disabled()
        assert help.locator('[data-prediction]').count()==2
        assert 'not-for-ipc' not in str(last('analyzeRoute'))
        help.locator('.route-consent input').check()
        frame('single-site')
        help.locator('button.primary').click()
        help.locator('[data-undo] summary').first.wait_for()
        choice=last('reassignRadarItem')
        assert choice['confirmDirect'] and choice['exactDomains'] and choice['host']=='www.work.example'
        assert not choice['processName'] and not choice.get('processPath')
        help.locator('[data-undo] summary').first.click()
        help.locator('[data-undo] button').click()
        help.locator('[data-undo]').wait_for(state='detached')
        page.keyboard.press('Escape')
        help.wait_for(state='detached')
        ev("""()=>emitState({mainConfirmed:false,mainBlocked:true,
          routeHealth:[{group:'MAIN-VPN',state:'empty',restricted:true}]})""")
        loc('.simple-emblem[data-connected=false]').wait_for()
        frame('recovering')
        if lang == 'ru':
            assert 'Откройте подписки и проверьте доступ' not in loc('.simple-home').inner_text()
            assert 'Открыть подписки' not in loc('.simple-home button.primary').inner_text()
        blocked_label = loc('.simple-home h1').inner_text()
        ev('''() => {window.beforeWithdrawal={servers:s.servers,subscriptions:s.subscriptions};
            emitState({servers:[],subscriptions:[{...s.subscriptions[0],enabled:true,accessWithdrawn:true}]})}''')
        page.wait_for_function('label=>document.querySelector(".simple-home h1").innerText!==label', arg=blocked_label)
        frame('withdrawn')
        assert loc('.simple-home button.soft').count() >= 2
        if lang=='ru':
            assert 'Провайдер приостановил доступ' in loc('.simple-home').inner_text()
            assert 'подключится сам' in loc('.simple-home').inner_text()
            assert 'Открыть подписки' in loc('.simple-home button.primary').inner_text()
        ev("""()=>emitState({servers:[window.beforeWithdrawal.servers[1]],
            mainAccessWithdrawn:true,subscriptions:[...s.subscriptions,window.beforeWithdrawal.subscriptions[1]]})""")
        page.wait_for_timeout(120)
        assert loc('.simple-home h1').inner_text() != blocked_label
        assert not loc('.simple-home [data-help]').count()
        ev('() => emitState({...window.beforeWithdrawal, mainAccessWithdrawn:false})')
        page.wait_for_function('label=>document.querySelector(".simple-home h1").innerText===label', arg=blocked_label)
        assert loc('.simple-home').inner_text().count(loc('.simple-home h1').inner_text()) == 1
        ev("""()=>emitState({mainBlocked:false,routeHealth:[{group:'MAIN-VPN',state:'retrying',restricted:true}]})""")
        loc('.simple-home button.primary').click()
        assert sent('retryRoutes') == retry_before + 1
        ev("""()=>emitState({waitingForNetwork:true,coreRunning:false,mainBlocked:false,routeHealth:[]})""")
        loc('.simple-home button.soft').nth(1).wait_for()
        frame('offline')
        assert loc('.simple-rules summary').inner_text() != activeRules
        offline = loc('.simple-home h1').inner_text()
        loc('.simple-home button.soft').first.click()
        assert sent('retryRoutes') == retry_before + 2
        loc('.simple-home button.primary').click()
        page.wait_for_function('()=>!s.waitingForNetwork')
        assert ev("()=>calls.filter(x=>x.action==='stopCore').length") == 1
        assert loc('.simple-home h1').inner_text() != offline
        ev('() => {window.holdStart=true}')
        loc('.simple-home button.primary').click()
        page.wait_for_function('()=>s.starting')
        assert loc('.simple-home button.primary').is_enabled()
        frame('starting')
        loc('.simple-home button.primary').click()
        page.wait_for_function('()=>!s.starting')
        ev('() => {window.holdStart=false;window.completeStart()}')
        loc('.simple-home button.soft').last.wait_for()
        page.wait_for_function('()=>!document.querySelector(".simple-home button.soft").disabled')
        assert ev("()=>calls.filter(x=>x.action==='stopCore').length") == 2
        assert not loc('.simple-home [data-connected=true]').count() and not loc('dialog[open]').count()
        loc('.simple-home button.soft').last.click()
        view.click()
        assert last('setSimpleMode') == dict(enabled=False)
        assert ev("s.mainRecovery.countries.join()") == 'DE'
        nav('dashboard')
        loc('.main-recovery input').uncheck()
        assert last('setMainRecovery') == dict(enabled=False, restricted=True, countries=['DE'])
        ev('''()=>{window.initialScope=structuredClone(s);emitState({mainSelectionMode:'CountryAuto',
            mainPinnedServer:null,subscriptions:[s.subscriptions[1]],servers:[s.servers[1]],
            mainRecovery:{...s.mainRecovery,profileIds:[s.subscriptions[0].id]}})}''')
        loc('.main-recovery > button').click()
        assert loc('.recovery-edit fieldset input').count()==2
        loc('dialog button.soft').last.click()
        ev('()=>emitState(window.initialScope)')
        ev("""()=>emitState({mainConfirmed:true,mainBlocked:false,coreRunning:true,
          routeHealth:[{group:'MAIN-VPN',state:'verified',restricted:true}]})""")
        nav('vps')
        tid = page.get_by_test_id
        wizard = tid('vps-wizard')
        frame('personal')
        art = loc('.figure svg').first
        before = art.bounding_box()
        tid('vps-options').click()
        frame('personal-options')
        assert art.bounding_box() == before
        tid('vps-options').click()
        def paste(block):
            ev("""text=>{const data=new DataTransfer();data.setData('text/plain',text);
                document.body.dispatchEvent(new ClipboardEvent('paste',{bubbles:true,cancelable:true,clipboardData:data}))}""",block)
        data = 'ssh root@192.0.2.21 -p 2222\nCountry: Germany\nPassword: fixture-only'
        paste(data+'\nIP: 192.0.2.22')
        assert tid('vps-install').is_disabled()
        paste(data)
        assert loc('#vps-host').input_value() == '192.0.2.21'
        tid('vps-install').click()
        f = loc('dialog[open] input')
        f.fill('SHA256:'+'B'*43)
        loc('dialog[open] .primary').click()
        assert last('personalServer')['action']=='cancel'
        assert not ev("()=>calls.some(c=>c.action==='personalServer' && c.payload.action==='inspect')")
        for action in ['cancel','save']:
            tid('vps-install').wait_for(state='visible')
            ev('flag=>window.pauseVps=flag', action=='cancel')
            paste(data+'\nFingerprint: SHA256:'+'A'*43)
            tid('vps-install').click()
            if action=='cancel':
                page.wait_for_function("()=>!!window.finishVps")
                frame('personal-progress')
                loc('.vfoot button').click()
                ev("()=>window.finishVps()")
            else:
                loc('.completeTitle').wait_for()
                frame('personal-saved')
            loc('.vstep').wait_for(state='detached')
            assert last('personalServer')['action']==action
            assert 'fixture-only' not in ev('JSON.stringify(__hostSession)')
            assert loc('#vps-password').input_value()==''
            assert ev("()=>calls.filter(x=>x.action==='personalServer'&&x.payload.action==='fingerprint').every(c=>c.payload.port===2222&&!c.payload.password)")
        ev("""()=>{window.savedServers=s.servers;
          emitState({activeMainNode:'demoVps',guardEnabled:false,coreRunning:true,mainVpnEnabled:true,
            servers:[...s.servers,{...s.servers[0],id:'demoVps',isPersonalServer:true}]})}""")
        disconnect = loc('.vfoot .btn.push')
        disconnect.click()
        loc('dialog[open]').wait_for()
        count = sent('toggleMainVpn')
        ev("()=>emitState({guardEnabled:true,guardState:'connected'})")
        loc('dialog[open]').wait_for(state='detached')
        assert sent('toggleMainVpn') == count
        disconnect.click()
        loc('dialog[open] .primary').click()
        assert last('toggleMainVpn') == {'enabled':False,'expectedGuard':True}
        ev("""()=>emitState({guardEnabled:false,guardState:'disabled',mainVpnEnabled:true,
          activeMainNode:window.savedServers[0].id,servers:window.savedServers})""")
        nav('game')
        ev("()=>emitState({servers:s.servers.map((n,i)=>i?n:{...n,name:'🇩🇪 Berlin '+'Long city '.repeat(15)})})")
        route_label = loc('.game-view .state .truncate')
        route_label.wait_for()
        assert route_label.evaluate("e=>e.scrollWidth>e.clientWidth && getComputedStyle(e).textOverflow==='ellipsis' && !e.textContent.includes('🇩🇪') && e.title.includes('Berlin')")
        frame('game')
        ev("()=>{window.holdGamePing=true;emitState({servers:s.servers.map((n,i)=>i?n:{...n,pingMs:null})})}")
        tid('game-apply').click()
        page.wait_for_function("()=>s.gameRegion==='eu'")
        assert ev("()=>s.gameServer===s.servers[0].id")
        frame('automatic')
        page.wait_for_function("()=>!!window.finishGamePing")
        assert last('startPingRun')['names']==ev("()=>[s.servers[0].id]")
        tid('game-manual').click()
        assert sent('startPingRun') == 1
        ev("()=>window.finishGamePing()")
        page.wait_for_function("()=>calls.filter(c=>c.action==='startPingRun').length===2")
        assert last('startPingRun')['names']==ev("()=>s.servers.slice(1).map(n=>n.id)")
        loc('.picker .server .ping').first.filter(has_text='17').wait_for()
        loc('.picker .server .ping').last.wait_for()
        loc('.game-view button.field').click()
        loc('.game-view .hint.row .push').wait_for()
        assert '17' in loc('.game-view .hint.row .ping').inner_text()
        tid('game-manual').click()
        page.wait_for_function("()=>calls.filter(c=>c.action==='startPingRun').length===3")
        assert last('startPingRun')['names']==ev("()=>s.servers.map(n=>n.id)")
        loc('.picker .server .ping').first.wait_for()
        frame('manual')
        loc('.picker .server').last.click()
        tid('game-apply').click()
        page.wait_for_function("()=>!s.gameRegion&&s.gameServer===s.servers.at(-1).id")
        assert not loc('.game-view .hint').inner_text().count('·')
        assert not loc('.game-view [data-game-tab],.game-journal,.game-prices').count()
        ev('()=>window.playing=true')
        page.wait_for_function("()=>document.querySelector('[data-testid=game-manual]').disabled")
        frame('game-active')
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
