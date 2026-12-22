"""Exercise initial data, rendering and out-of-order responses with the built UI."""
from pathlib import Path
from runpy import run_path
from playwright.sync_api import sync_playwright

features = run_path(str(Path(__file__).with_name('Test-UiFeatures.py')))
origin, mock, dist = (features[k] for k in ('origin', 'mock', 'dist'))
assets = {origin + p.relative_to(dist).as_posix(): p for p in dist.rglob('*') if p.is_file()}


def exercise(browser, case, response, language='ru'):
    viewport = {'width': 980, 'height': 640} if language == 'en' else {'width': 800, 'height': 600}
    page = browser.new_page(viewport=viewport, service_workers='block', locale=language)
    page.set_default_timeout(8500 if case == 'timeout' else 4500)

    def serve(route):
        path = assets.get(route.request.url)
        if path is None or (case == 'style' and path.suffix == '.css'):
            return route.abort()
        route.fulfill(path=path)

    page.route('**/*', serve)
    prefs = case if case in ('timeout','reject-prefs') else ''
    page.add_init_script("window.testHost={language:'"+language+"',prefs:'"+prefs.split('-')[0]+
                         "',getState:({handle,id,send,s})=>{" + response + "}};\n" + mock)
    if case.startswith('paused'):
        # Simulate the first paint being suspended by the compositor after native launch.
        page.add_init_script('window.requestAnimationFrame = () => 1;')
    if case == 'minimized':
        page.add_init_script("""
            window.minimized=true;
            const size=Object.getOwnPropertyDescriptor(Element.prototype, 'clientWidth').get;
            Object.defineProperty(Element.prototype, 'clientWidth', {get(){return window.minimized ? 0 : size.call(this);}});
            Object.defineProperty(document,'hidden',{get:()=>window.minimized});
        """)
    page.goto(origin+'index.html')
    if case == 'minimized':
        page.wait_for_function("() => calls.some(c=>c.action==='getState')")
        page.wait_for_timeout(1050)
        assert not page.evaluate("calls.some(c=>['uiReady','uiFailed'].includes(c.action))")
        page.evaluate("()=>{window.minimized=false; document.dispatchEvent(new Event('visibilitychange'))}")

    page.wait_for_function("() => calls.some(c=>['uiReady','uiFailed'].includes(c.action))", polling=40)
    signals = page.evaluate("calls.map(c=>c.action).filter(a=>['uiReady','uiFailed'].includes(a))")
    if case in ('simple', 'consent', 'paused', 'minimized'):
        assert signals == ['uiReady'], signals
        assert page.get_by_test_id('simple-home').is_visible()
        if case == 'consent':
            assert page.get_by_test_id('simple-home').locator('button.primary').inner_text() == 'Подключить'
    elif case in ('timeout','reject-prefs'):
        assert signals == ['uiReady'], signals
        assert page.locator('main').is_visible()
        assert 'private' not in page.locator('body').inner_text()
        assert page.evaluate("calls.some(c=>c.action==='getUiPreferences')")
    elif case == 'offline-empty':
        assert signals == ['uiReady'], signals
        pending = page.get_by_test_id('pending-empty')
        waiting, cancel = {'ru': ('Ждём сеть', 'Отменить подключение'),
                           'en': ('Waiting for network', 'Cancel connection'),
                           'zh-CN': ('正在等待网络', '取消连接')}[language]
        assert waiting in pending.inner_text()
        pending.get_by_role('button', name=cancel).click()
        pending.wait_for(state='detached')
        assert page.evaluate("calls.filter(c=>c.action==='stopCore').length") == 1
    elif case == 'order':
        assert signals == ['uiReady'], signals
        assert page.locator('.power-copy').get_attribute('data-mode') == 'stopped'
        assert page.locator('main').is_visible()
    else:
        assert signals == ['uiFailed'], (case, signals)
        assert page.evaluate("calls.find(c=>c.action==='uiFailed').payload") == {}
        if case != 'style':
            message = {'ru':'Не удалось загрузить состояние.', 'en':'Failed to load app state.',
                       'zh-CN':'无法加载应用状态。'}[language]
            assert message in page.get_by_role('alert').inner_text()
            assert 'private' not in page.locator('body').inner_text()
    page.close()


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    exercise(browser, 'reject-prefs', 'return send(s);')
    exercise(browser, 'timeout', 'return send(s);')
    exercise(browser, 'bad', 'return send({});')
    exercise(browser, 'style', 'return send(s);')
    exercise(browser, 'simple', 'return send({...s,simpleMode:true});')
    exercise(browser, 'consent', """
        s.subscriptions[1].meta = {...s.subscriptions[1].meta, hwidConsentNeeded:true};
        return send({...s,language:'ru',simpleMode:true,coreRunning:false,mainVpnEnabled:true});
    """)
    exercise(browser, 'minimized', 'return send({...s,simpleMode:true});')
    exercise(browser, 'paused', 'return send({...s,simpleMode:true});')
    exercise(browser, 'paused-bad', 'return send({});')
    for language in ('ru','en','zh-CN'):
        exercise(browser, 'reject', "return handle({data:{type:'response',id,ok:false,error:'private stack'}});", language)
        exercise(browser, 'offline-empty', """
            return send({...s,simpleMode:false,coreRunning:false,waitingForNetwork:true,servers:[],subscriptions:[],
                subscription:{...s.subscription,nodeCount:0,loaded:false,hasSourceUrl:false}});
        """, language)
    exercise(browser, 'order', """
        const stale={...s,sequence:1,coreRunning:true,mainVpnEnabled:true,mainConfirmed:true};
        emitState({sequence:2,coreRunning:false});
        return setTimeout(()=>send(stale), 100);
    """)
    browser.close()
    print('UI startup and stale responses passed')
