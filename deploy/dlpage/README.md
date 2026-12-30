# Страница каталога приложений (`dlpage`)

Статическая витрина приложений (`index.html` + иконки в `icons/`).

На странице `index.html` запрашивается `/manifest.json`. В репозитории лежит публичный шаблон `manifest-public.json`, поэтому при публикации на веб-сервере (Caddy/Nginx) переименуйте его в `manifest.json` или настройте rewrite/алиас `/manifest.json` → `manifest-public.json`.
