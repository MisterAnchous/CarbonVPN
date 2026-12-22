export const words = {
  ru: {
    intro: 'CarbonVPN отправляет разработчику время и тип событий, открытый раздел, версии Windows и программ, параметры подключения и показатели нагрузки.',
    text: 'Случайный ID связывает отчёты. В них нет IP-адресов, ссылок, ключей, имён, путей, текста ошибок и истории трафика. Cloudflare видит адрес подключения. На ПК хранятся до 2048 событий за 7 дней, на сервере — 30 дней. Отключение в настройках очистит очередь и сбросит ID. Уже отправленные данные отозвать нельзя. Отказ не влияет на VPN.',
    yes: 'Разрешить', no: 'Не отправлять', toggle: 'Отправлять автоматические отчёты',
    id: 'Ваш ID', copy: 'Копировать', copied: 'Скопировано', feedback: 'Написать в Telegram',
    error: 'Не удалось выполнить действие. Попробуйте ещё раз.',
  },
  en: {
    intro: 'CarbonVPN sends the developer event types and times, the current screen, Windows and software versions, connection settings and resource usage.',
    text: 'A random ID links reports. They exclude IP addresses, links, keys, names, paths, error text and traffic history. Cloudflare sees the connecting address. This PC queues up to 2,048 events for 7 days. The server keeps reports for 30 days. Turning this off in Settings clears the queue and resets the ID. Data already sent cannot be recalled. Declining does not affect the VPN.',
    yes: 'Allow', no: 'Do not send', toggle: 'Send automatic reports',
    id: 'Your ID', copy: 'Copy', copied: 'Copied', feedback: 'Contact the developer on Telegram',
    error: 'Could not complete the action. Please try again.',
  },
  'zh-CN': {
    intro: 'CarbonVPN 会向开发者发送事件类型和时间、当前页面、Windows 和软件版本、连接设置及资源使用情况。',
    text: '随机 ID 用于关联报告。报告不含 IP 地址、链接、密钥、名称、路径、错误文本或流量历史。Cloudflare 可看到连接地址。本机队列最多保留 7 天或 2048 条事件，服务器保留 30 天。在设置中关闭后会清空队列并重置 ID。已发送的数据无法撤回。拒绝不影响 VPN 使用。',
    yes: '允许', no: '不发送', toggle: '发送自动报告',
    id: '您的 ID', copy: '复制', copied: '已复制', feedback: '通过 Telegram 联系开发者',
    error: '操作失败，请重试。',
  },
};
