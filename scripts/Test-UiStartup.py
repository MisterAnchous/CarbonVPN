"""Exercise initial data, rendering and out-of-order responses with the built UI."""
from pathlib import Path
from runpy import run_path
from playwright.sync_api import sync_playwright

features = run_path(str(Path(__file__).with_name('Test-UiFeatures.py')))
origin, mock, dist = (features[k] for k in ('origin', 'mock', 'dist'))
assets = {origin + p.relative_to(dist).as_posix(): p for p in dist.rglob('*') if p.is_file()}


def exercise(browser, case, response):
    page = browser.new_page(viewport={'width': 800, 'height': 600}, service_workers='block')
    page.set_default_timeout(4500)

    def serve(route):
        path = assets.get(route.request.url)
        if path is None or (case == 'style' and path.suffix == '.css'):
            return route.abort()
        route.fulfill(path=path)

    page.route('**/*', serve)
    page.add_init_script(mock.replace("case 'getState':return send(s);", "case 'getState': " + response))
    page.goto(origin+'index.html')
    page.wait_for_function("() => calls.some(c=>['uiReady','uiFailed'].includes(c.action))")
    signals = page.evaluate("calls.map(c=>c.action).filter(a=>['uiReady','uiFailed'].includes(a))")
    if case == 'order':
        assert signals == ['uiReady'], signals
        assert page.locator('.power-copy').get_attribute('data-mode') == 'stopped'
        assert page.locator('main').is_visible()
    else:
        assert signals == ['uiFailed'], (case, signals)
    page.close()


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    exercise(browser, 'reject', "return handle({data:{type:'response',id,ok:false,error:'offline'}});")
    exercise(browser, 'bad', 'return send({});')
    exercise(browser, 'style', 'return send(s);')
    exercise(browser, 'order', """
        const stale={...s,sequence:1,coreRunning:true,mainVpnEnabled:true,mainConfirmed:true};
        emitState({sequence:2,coreRunning:false});
        return setTimeout(()=>send(stale), 100);
    """)
    browser.close()
    print('UI startup and stale responses passed')
