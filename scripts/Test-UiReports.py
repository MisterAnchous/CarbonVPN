from pathlib import Path
from runpy import run_path
from playwright.sync_api import sync_playwright

features = run_path(str(Path(__file__).with_name('Test-UiFeatures.py')))
origin, mock, dist = (features[k] for k in ('origin', 'mock', 'dist'))
assets = {origin + p.relative_to(dist).as_posix(): p for p in dist.rglob('*') if p.is_file()}

with sync_playwright() as pw:
    browser = pw.chromium.launch()
    for language, title, yes, no, copy_text in [
        ('ru', 'Отчёты об ошибках', 'Разрешить', 'Не отправлять', 'Копировать'),
        ('en', 'Error reports', 'Allow', 'Do not send', 'Copy'),
        ('zh-CN', '错误报告', '允许', '不发送', '复制'),
    ]:
        page = browser.new_page(viewport={'width': 800, 'height': 600}, service_workers='block', locale=language)
        page.route('**/*', lambda route: route.fulfill(path=assets[route.request.url]) if route.request.url in assets else route.abort())
        page.add_init_script("window.testHost={language:'"+language+"',choice:{decided:false,clientId:null}};\n"+mock)
        page.add_init_script("Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => { window.copiedId = text; }}})")
        page.goto(origin+'index.html')
        dialog = page.get_by_role('dialog', name=title)
        dialog.wait_for(timeout=5000)
        assert dialog.bounding_box()['width'] <= 800
        fault = """() => window.dispatchEvent(new ErrorEvent('error', {message:'private',filename:'private'}))"""
        page.evaluate(fault)
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').length") == 0
        shots = Path(__file__).resolve().parents[1] / 'artifacts' / 'reports-ui' / language
        shots.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(shots / 'consent.png'), animations='disabled')
        page.evaluate("testHost.rejectReports=true")
        dialog.get_by_role('button', name=yes).click()
        dialog.get_by_role('alert').wait_for()
        assert 'private' not in dialog.inner_text()
        assert page.evaluate("testHost.choice.decided") is False
        page.evaluate(fault)
        assert not page.evaluate("calls.some(c=>c.action==='reportUiFault')")
        page.evaluate("testHost.rejectReports=false")
        dialog.get_by_role('button', name=yes).click()
        dialog.wait_for(state='detached')
        page.locator('[data-nav="settings"]').click()
        page.locator('[data-settings-cat="4"]').click()
        card = page.locator('#reports-help').locator('..')
        card.locator('summary').click()
        copy = card.get_by_role('button', name=copy_text)
        size = copy.bounding_box()
        assert 24 <= size['width'] <= 28 and 24 <= size['height'] <= 28, size
        card.screenshot(path=str(shots / 'id.png'), animations='disabled')
        copy.click()
        assert page.evaluate('window.copiedId') == 'ABC123DEF456'
        assert card.get_by_role('status').inner_text()
        card.screenshot(path=str(shots / 'settings.png'), animations='disabled')
        page.evaluate(fault)
        page.evaluate(fault)
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').map(c=>c.payload)") == [{'kind':'script'}]
        page.evaluate("() => window.dispatchEvent(new Event('unhandledrejection'))")
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').map(c=>c.payload)") == [
            {'kind':'script'}, {'kind':'promise'}]
        switch = card.get_by_role('switch')
        assert switch.get_attribute('aria-checked') == 'true'
        switch.click()
        card.get_by_role('button', name=copy_text).wait_for(state='detached')
        assert switch.get_attribute('aria-checked') == 'false'
        assert page.evaluate("calls.filter(c=>c.action==='setReports').map(c=>c.payload.enabled)") == [True, True, False]
        page.evaluate("() => window.dispatchEvent(new Event('unhandledrejection'))")
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').length") == 2
        assert not card.get_by_text('ABC123DEF456').count()
        page.reload()
        dialog.wait_for()
        dialog.get_by_role('button', name=no).click()
        dialog.wait_for(state='detached')
        page.evaluate(fault)
        assert page.evaluate("calls.filter(c=>c.action==='setReports').at(-1).payload.enabled") is False
        assert page.evaluate("calls.filter(c=>c.action==='reportUiFault').length") == 0
        page.close()
    browser.close()
print('Reports consent in three languages passed')
