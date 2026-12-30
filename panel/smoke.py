"""Run with Playwright for Python and local Chrome against the standalone mock."""

import sys
from playwright.sync_api import sync_playwright
from pathlib import Path

with sync_playwright() as pw:
    b = pw.chromium.launch(
        channel="chrome",
        args=["--disable-background-networking", "--disable-sync", "--disable-component-update"],
    )
    p = b.new_page(viewport={"width": 1600, "height": 850})
    errors = []
    p.on("pageerror", lambda e: errors.append(str(e)[:180]))
    p.on("console", lambda e: errors.append(e.text[:140]) if e.type == "error" else None)
    p.set_default_timeout(6500)
    p.goto(Path(sys.argv[1]).resolve().as_uri())
    p.wait_for_timeout(900)
    p.get_by_label("Изменить Автовыбор", exact=True).first.wait_for()
    p.get_by_label("Создать автовыбор", exact=True).click()
    dialog = p.get_by_role("dialog")
    dialog.locator("input").first.fill("Европа")
    dialog.get_by_text("Выбрать всё", exact=True).first.click()
    dialog.locator("button.ant-btn-primary").last.click()
    p.wait_for_timeout(450)

    p.get_by_label("Назначить Европа", exact=True).first.click()
    dialog.get_by_text("anna", exact=True).click()
    dialog.locator("button.ant-btn-primary").last.click()
    p.wait_for_timeout(360)
    p.reload()
    p.get_by_label("Меню Европа", exact=True).first.click()
    p.get_by_text("Проверить выдачу", exact=True).first.click()
    p.wait_for_timeout(300)
    assert "⚡ Европа · Xray JSON" in dialog.inner_text()
    dialog.locator(".ant-select").last.click()
    p.locator(".ant-select-item-option").filter(has_text="Hiddify").last.click()
    assert "Обычные ссылки" in dialog.inner_text()
    dialog.locator(".ant-modal-close").click()
    dialog.wait_for(state="hidden")
    p.get_by_text("Клиенты", exact=True).first.click()
    p.wait_for_timeout(650)
    p.locator(".ant-table-row .anticon-edit").first.click()
    p.wait_for_timeout(650)

    assert "⚡ Европа" in dialog.inner_text()
    dialog.locator(".ant-form-item").filter(has_text="Только доступные клиенту").locator(
        ".ant-select-selection-item-remove, .ant-select-remove"
    ).first.click()
    dialog.locator("button.ant-btn-primary").last.click()
    dialog.wait_for(state="hidden")
    assert p.evaluate(
        "JSON.parse(localStorage['sally-313-demo-v1']).profiles.map(x=>x.members)"
    ) == [["ivan"], ["anna"]]
    p.get_by_text("Входящие", exact=True).first.click()
    p.get_by_label("Меню Европа", exact=True).first.click()
    p.get_by_text("Удалить", exact=True).last.click()
    dialog.locator("button.ant-btn-primary").last.click()
    dialog.wait_for(state="hidden")
    p.reload()
    p.get_by_label("Изменить Автовыбор", exact=True).first.wait_for()
    assert p.get_by_label("Меню Европа", exact=True).count() == 0
    p.set_viewport_size({"width": 390, "height": 844})
    p.wait_for_timeout(450)
    p.get_by_label("Создать автовыбор", exact=True).click()
    dialog.wait_for()
    assert p.evaluate("document.body.scrollWidth") <= 390
    assert not errors, errors
    b.close()
    print("OK: create, assign, reload, preview, client edit, delete, mobile")
