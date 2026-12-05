<p align="center">
  <img src="./logo-main.png" width="88" height="88" alt="">
</p>

<h1 align="center">UniNet</h1>

<p align="center"><strong>VPN, Zapret, Telegram-прокси и DNS в одном приложении для Windows</strong></p>

<p align="center">
  <a href="https://github.com/gl1st4321/UniNet/releases/download/v0.1.18/UniNet-Setup-0.1.18.exe"><img src="./docs/download-windows.svg" width="242" height="46" alt="Скачать для Windows"></a>
</p>

<p align="center">
  Windows 10 / 11 · x64 · <a href="https://github.com/gl1st4321/UniNet/releases/tag/v0.1.18">Версия 0.1.18</a><br>
  <a href="https://github.com/gl1st4321/UniNet/releases/latest">Последний релиз</a> · <a href="#установка">Установка</a> · <a href="./GUIDES.md">Гайды</a>
</p>

## Установка

1. Скачайте [UniNet-Setup-0.1.18.exe](https://github.com/gl1st4321/UniNet/releases/download/v0.1.18/UniNet-Setup-0.1.18.exe).
2. Запустите установщик и подтвердите запрос Windows. Права администратора нужны для установки сетевой службы UniNet.
3. Откройте UniNet из меню «Пуск». Для VPN откройте вкладку **VPN**, вставьте подписку или ключ, выберите сервер и нажмите **Подключить**. Остальные модули включаются на главном экране.

Список сборок и изменений доступен в [истории релизов](https://github.com/gl1st4321/UniNet/releases).

## Интерфейс

![Главное окно UniNet с VPN, Zapret, TG WS Proxy и DNS AI](./docs/overview.png)

## Возможности

| Модуль | Что можно делать |
| --- | --- |
| **VPN** | Импортировать подписки, ключи и файлы конфигурации. Обновлять список серверов и измерять задержку HTTPS через них. |
| **Маршруты** | Направлять приложения и сайты через VPN, Zapret или напрямую. Редактировать правила списком или перетаскивать приложения между колонками. |
| **Zapret** | Загружать релизы Flowseal, подбирать стратегии, редактировать списки и настраивать Game Filter и IPSet. |
| **TG WS Proxy** | Запускать локальный прокси и открывать его параметры в Telegram Desktop. |
| **DNS AI и Cloudflare** | Выбирать DNS-профиль, добавлять домены и включать 1.1.1.1. Для WARP используется официальный клиент Cloudflare. |
| **Roblox и RuTracker** | Проверять загрузку миниатюр Roblox и включать для них точечный DNS. Настраивать маршрут RuTracker через Zapret или VPN. |
| **Свой прокси и VLESS** | Запускать локальный HTTP/SOCKS5-прокси с паролем. Импортировать ключ VLESS или клиентский JSON XRay Reality с сервера Amnezia. |
| **Диагностика** | Проверять соединение, копировать отчёт и искать конфликтующие сетевые службы. |

VPN работает на sing-box и использует ваш сервер или подписку. Для совместимых ссылок Happ в UniNet можно подключить hpwnr. Если поставщик выдаёт ссылку активации с привязкой к Happ, запросите у него универсальную подписку.

### Горячие клавиши и трей

<kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>Alt</kbd> + <kbd>U</kbd> открывает и закрывает панель в правом нижнем углу экрана. Сочетание можно сменить в **Настройки → Быстрое управление**.

В панели <kbd>1</kbd> переключает VPN, <kbd>2</kbd> — Zapret, <kbd>3</kbd> — TG WS Proxy, <kbd>4</kbd> — DNS AI. Левый клик по значку в трее открывает главное окно, правый — меню трея.

## Сборка из исходников

Понадобятся Windows x64, Go 1.23 или новее и Microsoft Edge WebView2. Для сборки установщика нужен Inno Setup 6.

```powershell
go generate ./...
go test ./...
$version = (Get-Content VERSION -Raw).Trim()
go build -trimpath -tags production -ldflags '-s -w -H=windowsgui' -o "dist/UniNet-$version.exe" .
ISCC.exe installer/UniNet.iss
```

## Обратная связь

О проблемах и предложениях можно написать в [Issues](https://github.com/gl1st4321/UniNet/issues). Для бага приложите версию UniNet, версию Windows и шаги воспроизведения. Перед публикацией скриншотов или диагностики скройте ключи, адреса подписок и личные данные.

Исходный код распространяется под лицензией [MIT](./LICENSE). Лицензии сторонних компонентов перечислены в [THIRD_PARTY.md](./THIRD_PARTY.md).
