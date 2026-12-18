from pathlib import Path
from runpy import run_path
from playwright.sync_api import sync_playwright

features = run_path(str(Path(__file__).with_name('Test-UiFeatures.py')))
origin, mock, dist = (features[k] for k in ('origin', 'mock', 'dist'))
assets = {origin + p.relative_to(dist).as_posix(): p for p in dist.rglob('*') if p.is_file()}

with sync_playwright() as pw:
    browser = pw.chromium.launch()
    for language, title, no in [('ru', 'Автоматические отчёты', 'Не отправлять'), ('en', 'Automatic reports', 'Do not send'), ('zh-CN', '自动报告', '不发送')]:
        page = browser.new_page(viewport={'width': 800, 'height': 600}, service_workers='block')
        page.route('**/*', lambda route: route.fulfill(path=assets[route.request.url]) if route.request.url in assets else route.abort())
        script = mock.replace("s.language='ru'", "s.language='" + language + "'")
        script = script.replace('language:"ru",systemAllowed', 'language:"' + language + '",systemAllowed')
        script = script.replace("case 'getState':return send(s);", """case 'getReports':return send(window.choice || {decided:false,clientId:null});
        case 'setReports':window.choice={decided:true,clientId:payload.enabled?'ABC123DEF456':null};return send(window.choice);
        case 'reportUiFault':return send({ok:true});
        case 'getState':return send(s);""")
        page.add_init_script(script)
        page.add_init_script("Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => { window.copiedId = text; }}})")
        page.goto(origin+'index.html')
        dialog = page.get_by_role('dialog', name=title)
        dialog.wait_for(timeout=5000)
        assert dialog.bounding_box()['width'] <= 800
        fault = """() => window.dispatchEvent(new ErrorEvent('error', {message:'private',filename:'private'}))"""
        page.evaluate(fault)
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').length") == 0
        if language == 'ru':
            shots = Path(__file__).resolve().parents[1] / 'artifacts' / 'reports-ui'
            shots.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(shots / 'consent.png'), animations='disabled')
            dialog.get_by_role('button', name='Разрешить').click()
            dialog.wait_for(state='detached')
            page.locator('[data-nav="settings"]').click()
            page.locator('[data-settings-cat="4"]').click()
            card = page.locator('#reports-help').locator('..')
            card.get_by_role('button', name='Копировать').click()
            assert page.evaluate('window.copiedId') == 'ABC123DEF456'
            card.screenshot(path=str(shots / 'settings.png'), animations='disabled')
            page.evaluate(fault)
            page.evaluate(fault)
            assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').map(c=>c.payload)") == [{'kind':'script'}]
            switch = card.get_by_role('switch')
            assert switch.get_attribute('aria-checked') == 'true'
            switch.click()
            card.get_by_role('button', name='Копировать').wait_for(state='detached')
            assert switch.get_attribute('aria-checked') == 'false'
            assert page.evaluate("calls.filter(c=>c.action==='setReports').map(c=>c.payload.enabled)") == [True, False]
            page.evaluate("() => window.dispatchEvent(new Event('unhandledrejection'))")
            assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').length") == 1
            page.close()
            continue
        dialog.get_by_role('button', name=no).click()
        dialog.wait_for(state='detached')
        page.evaluate(fault)
        assert page.evaluate("calls.filter(c=>c.action==='setReports').at(-1).payload.enabled") is False
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').length") == 0
        page.close()
    browser.close()
print('Reports consent in three languages passed')
