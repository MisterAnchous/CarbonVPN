// Consume only labelled server credentials or a single SSH destination.
// Never execute pasted commands, forward the original block, or guess account passwords.
export function parseVpsDetails(text: string) {
  if (!text || text.length > 8192 || text.includes('\0')) return null;
  const data = { address: '', port: '', user: '', password: '', country: '', fingerprint: '' };
  const addr = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$/;
  const set = (key: keyof typeof data, value: string) => {
    if (data[key] && data[key] !== value) return false;
    data[key] = value;
    return true;
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const pass = raw.match(/^\s*(?:(?:root|ssh|vps|server)[ -]?)?(?:password|пароль(?: (?:сервера|root|ssh|vps))?|服务器密码|密码)\s*[:=：][ \t]?(.*)$/i);
    if (pass) {
      if (!set('password', pass[1]) || pass[1].length > 1024) return null;
      continue;
    }
    const ssh = line.match(/^(?:ssh\s+)?(?:-p\s+(\d{1,5})\s+)?([\w.-]+)@([\d.:]+)(?:\s+-p\s+(\d{1,5}))?$/i);
    if (ssh && (!set('user', ssh[2]) || (ssh[1] && !set('port', ssh[1])) || (ssh[4] && !set('port', ssh[4])))) return null;
    const host = (ssh?.[3] || line.replace(/^(?:ip(?:v4)?(?:[ -]?(?:address|адрес))?|server(?: address)?|host|сервер|адрес(?: сервера)?|服务器地址)\s*[:=：]\s*/i, '')).match(addr);
    if (host) {
      if (!set('address', host[1]) || (host[2] && !set('port', host[2]))) return null;
      continue;
    }
    const pair = line.match(/^([^:=：]+)\s*[:=：]\s*(.+)$/);
    if (!pair) continue;
    const field = pair[1].trim().toLowerCase(), value = pair[2].trim();
    if (/^(user(name)?|login|логин|пользователь|имя пользователя|用户名)$/.test(field) && !set('user',value)) return null;
    if (/^(ssh[ -]?)?(port|порт|端口)( ssh)?$/.test(field) && !set('port',value)) return null;
    if (/^(country|страна|国家)$/.test(field) && (value.length > 64 || !set('country',value.toUpperCase()))) return null;
    if (/^(host key|fingerprint|отпечаток(?: ключа)?|主机指纹)$/.test(field) && !set('fingerprint',value)) return null;
  }
  if (!data.address || !/^\d{1,5}$/.test(data.port || '22') || data.address.split('.').some(s => +s>255)) return null;
  return data;
}
