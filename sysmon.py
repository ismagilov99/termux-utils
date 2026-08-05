#!/data/data/com.termux/files/usr/bin/python3
# SWILL System Monitor v3.6 - Final Full Edition (Task Manager & Kill)
import os, time, subprocess, json, socket, urllib.request, re, sys, argparse, select
from datetime import datetime, timedelta

# ===== КОНФИГУРАЦИЯ =====
CONFIG = {
    "ping_timeout": 2,
    "external_ip_timeout": 5,
    "normal_interval": 10,
    "eco_interval": 20,
    "ping_host": "8.8.8.8",
}

# ===== ТЕМЫ =====
THEMES = {
    'pro':   {'r': '\033[91m', 'g': '\033[92m', 'b': '\033[94m', 'y': '\033[93m', 'm': '\033[36m', 'c': '\033[37m', 'w': '\033[97m', 'reset': '\033[0m', 'bold': '\033[1m', 'dim': '\033[2m'},
    'hacker': {'r': '\033[91m', 'g': '\033[92m', 'b': '\033[92m', 'y': '\033[93m', 'm': '\033[32m', 'c': '\033[32m', 'w': '\033[97m', 'reset': '\033[0m', 'bold': '\033[1m', 'dim': '\033[2m'},
    'kill':  {'r': '\033[91m', 'g': '\033[31m', 'b': '\033[31m', 'y': '\033[93m', 'm': '\033[91m', 'c': '\033[31m', 'w': '\033[97m', 'reset': '\033[0m', 'bold': '\033[1m', 'dim': '\033[2m'}
}

CURRENT_THEME = 'pro'
C = THEMES[CURRENT_THEME]
START_TIME = time.time()
PROCESS_MODE = False

def set_theme(theme_name):
    global C, CURRENT_THEME
    if theme_name in THEMES:
        C = THEMES[theme_name]
        CURRENT_THEME = theme_name

def progress_bar(value, w=10):
    try:
        if 'N/A' in value or '%' not in value:
            return '░' * w
        v = float(value.replace('%',''))
        fill = '▓' * int(round(v/100*w))
        empty = '░' * (w - int(round(v/100*w)))
        return f"{fill}{empty}"
    except:
        return '░' * w

def colorize(value, danger=90):
    try:
        if 'N/A' in value or '%' not in value:
            return f"{C['c']}{value}{C['reset']}"
        v = float(value.replace('%',''))
        if v >= danger:
            return f"{C['r']}{value}{C['reset']}"
        elif v >= 75:
            return f"{C['y']}{value}{C['reset']}"
        else:
            return f"{C['g']}{value}{C['reset']}"
    except:
        return f"{C['c']}{value}{C['reset']}"

def colorize_process(cpu, mem):
    try:
        cpu_f = float(str(cpu).replace('%', '').strip())
        mem_f = float(str(mem).replace('%', '').strip())
        if cpu_f > 50 or mem_f > 50:
            return C['r']
        elif cpu_f > 20 or mem_f > 20:
            return C['y']
        else:
            return C['g']
    except:
        return C['c']

# ---- БАЗОВЫЕ ФУНКЦИИ ----
def get_time():
    return datetime.now().strftime("%d.%m.%Y %H:%M:%S")

def get_uptime():
    try:
        with open('/proc/uptime', 'r') as f:
            uptime_sec = float(f.read().split()[0])
        hours = int(uptime_sec // 3600)
        minutes = int((uptime_sec % 3600) // 60)
        return f"{hours}ч {minutes}м"
    except:
        return "N/A"

def get_kernel():
    try:
        return subprocess.check_output(['uname','-r'], text=True).strip()
    except:
        return "N/A"

def get_ext_ip():
    try:
        with urllib.request.urlopen('https://ifconfig.me/ip', timeout=CONFIG["external_ip_timeout"]) as r:
            return r.read().decode().strip()
    except:
        return "N/A"

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "N/A"

def get_ssid():
    try:
        out = subprocess.check_output(['termux-wifi-connectioninfo'], text=True, timeout=2)
        m = re.search(r'"ssid":\s*"([^"]+)"', out)
        return m.group(1) if m else "No Wi-Fi"
    except:
        return "No Wi-Fi"

def get_mem():
    try:
        out = subprocess.check_output(['free','-m'], text=True)
        for l in out.split('\n'):
            if 'Mem:' in l:
                p = l.split()
                return f"{((int(p[2]) / int(p[1])) * 100):.1f}%"
        return "N/A"
    except:
        return "N/A"

def get_disk():
    try:
        path = os.path.expanduser('~/storage/shared')
        if not os.path.exists(path):
            path = os.path.expanduser('~')
        s = os.statvfs(path)
        return f"{(((s.f_frsize * s.f_blocks) - (s.f_frsize * s.f_bfree)) / (s.f_frsize * s.f_blocks) * 100):.1f}%"
    except:
        return "N/A"

def get_battery():
    try:
        out = subprocess.run(['termux-battery-status'], capture_output=True, text=True, timeout=2)
        if out.returncode == 0:
            data = json.loads(out.stdout)
            if 'percentage' in data:
                return data
    except:
        pass
    return None

def get_weather():
    try:
        with urllib.request.urlopen('http://wttr.in/?format=%c+%t', timeout=3) as r:
            return r.read().decode().strip()
    except:
        return "---"

def get_active_interface():
    try:
        out = subprocess.check_output(['ip', 'a'], text=True, timeout=2)
        for line in out.split('\n'):
            if 'wlan' in line or 'wlp' in line:
                return line.split(':')[1].strip()
        return None
    except:
        return None

def get_wifi_signal(ssid):
    if ssid == "No Wi-Fi":
        return "[Выключен]"
    try:
        out = subprocess.check_output(['termux-wifi-connectioninfo'], text=True, timeout=2)
        m = re.search(r'"signal_strength":\s*(-?\d+)', out)
        if m:
            return f"{m.group(1)} dBm"
    except:
        pass
    iface = get_active_interface()
    if iface:
        try:
            out = subprocess.check_output(['iwconfig', iface], text=True, timeout=2, stderr=subprocess.DEVNULL)
            m = re.search(r'Signal level=(-?\d+)', out)
            if m:
                return f"{m.group(1)} dBm"
        except:
            pass
    try:
        with open('/proc/net/wireless', 'r') as f:
            lines = f.readlines()
            for line in lines[2:]:
                parts = line.split()
                if len(parts) > 3:
                    return f"{parts[3]} dBm"
    except:
        pass
    return "N/A"

def get_carrier():
    try:
        out = subprocess.check_output(['getprop', 'gsm.operator.alpha'], text=True, timeout=2).strip()
        if out:
            return out
    except:
        pass
    return "N/A"

def get_swap():
    try:
        out = subprocess.check_output(['free','-m'], text=True)
        for l in out.split('\n'):
            if 'Swap:' in l:
                parts = l.split()
                total = int(parts[1])
                used = int(parts[2])
                if total > 0:
                    return f"{used/total*100:.1f}% ({used}MB/{total}MB)"
                return "Нет SWAP"
        return "N/A"
    except:
        return "N/A"

def get_cpu_freq():
    try:
        out = subprocess.check_output(['cat', '/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq'], text=True).strip()
        return f"{int(out)//1000} MHz"
    except:
        return "N/A"

def get_cpu_cores():
    try:
        out = subprocess.check_output(['grep', '-c', 'processor', '/proc/cpuinfo'], text=True).strip()
        return f"{out} cores"
    except:
        return "N/A"

def get_ping():
    try:
        gw = CONFIG["ping_host"]
        try:
            gw_out = subprocess.check_output(['ip', 'route', 'show', 'default'], text=True, timeout=1)
            if gw_out:
                gw = gw_out.split()[2]
        except:
            pass
        out = subprocess.check_output(['ping', '-c', '1', '-W', '1', gw], text=True, timeout=CONFIG["ping_timeout"])
        for line in out.split('\n'):
            if 'time=' in line:
                return f"{line.split('time=')[1].split(' ')[0]} ms"
        return "N/A"
    except:
        return "N/A"

def get_midnight_timer():
    try:
        now = datetime.now()
        tomorrow = datetime(now.year, now.month, now.day) + timedelta(days=1)
        delta = tomorrow - now
        return f"{delta.seconds//3600}ч {(delta.seconds%3600)//60}м"
    except:
        return "N/A"

def get_top_processes(limit=3):
    try:
        out = subprocess.check_output(['ps', '-eo', 'pid,pcpu,pmem,comm', '--sort=-pcpu'], text=True, timeout=2)
        res = []
        for line in out.split('\n')[1:]:
            if line.strip():
                parts = line.split(None, 3)
                if len(parts) == 4:
                    res.append((parts[0], parts[1], parts[2], parts[3][:30]))
        if len(res) >= limit:
            return res[:limit]
    except:
        pass
    try:
        out = subprocess.check_output(['ps', 'aux'], text=True, timeout=2)
        res = []
        for line in out.split('\n')[1:]:
            if line.strip():
                parts = line.split(None, 10)
                if len(parts) >= 11:
                    res.append({'pid': parts[1], 'cpu': parts[2], 'mem': parts[3], 'name': parts[10]})
        res.sort(key=lambda x: float(x['cpu']), reverse=True)
        return [(r['pid'], r['cpu'], r['mem'], r['name'][:30]) for r in res[:limit]]
    except:
        pass
    return []

def get_network_summary():
    try:
        reports = os.path.expanduser('~/storage/shared/SWILL_Reports')
        if not os.path.exists(reports):
            return "Нет данных"
        files = [f for f in os.listdir(reports) if f.endswith('.json') and f.startswith('audit_')]
        if not files:
            return "Нет данных"
        latest = max(files, key=lambda f: os.path.getmtime(os.path.join(reports, f)))
        with open(os.path.join(reports, latest), 'r') as f:
            data = json.load(f)
        scores = [d.get('score', 0) for d in data]
        avg_score = sum(scores) // len(scores) if scores else 0
        return f"Устр-в: {len(data)} | Ср. балл: {avg_score}/100"
    except:
        return "N/A"

def get_hostname():
    try:
        return socket.gethostname()
    except:
        return "N/A"

def get_device_model():
    try:
        return subprocess.check_output(['getprop', 'ro.product.model'], text=True).strip()
    except:
        return "N/A"

def kill_process(pid):
    try:
        subprocess.run(['kill', '-9', str(pid)], timeout=2)
        return f"Процесс {pid} завершён."
    except:
        return "Ошибка завершения."

# ---- ОТРИСОВКА ИНТЕРФЕЙСА ----
def draw_normal_mode(eco_label, sleep_time_val, hide_battery, hide_gps):
    t = get_time()
    u = get_uptime()
    k = get_kernel()
    lip = get_local_ip()
    eip = get_ext_ip() if not hide_gps else "N/A"
    ssid = get_ssid()
    
    mem = get_mem()
    disk = get_disk()
    cpu_freq = get_cpu_freq()
    cpu_cores = get_cpu_cores()
    ping = get_ping()
    midnight = get_midnight_timer()
    
    wifi_signal = get_wifi_signal(ssid)
    carrier = get_carrier()
    swap = get_swap()
    hostname = get_hostname()
    model = get_device_model()
    
    elapsed = time.time() - START_TIME
    s_time = f"{int(elapsed//3600)}ч {int((elapsed%3600)//60)}м {int(elapsed%60)}с"
    
    processes = get_top_processes(3)
    weather = get_weather()
    net_summary = get_network_summary()

    theme_names = {'pro': 'ПРОФЕССИОНАЛЬНЫЙ', 'hacker': 'ХАКЕРСКИЙ', 'kill': 'УБИЙСТВЕННЫЙ'}
    print(f"{C['b']}┌────────────────────────────────────────────────────────────────────────────┐{C['reset']}")
    print(f"{C['b']}│{C['bold']} {C['m']}[SYS] System Monitor SWILL v3.6 Task Manager [РЕЖИМ: {theme_names[CURRENT_THEME]}]{C['reset']}      {C['b']}│{C['reset']}")
    print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ВРЕМЯ:{C['reset']} {C['g']}{t:<21}{C['reset']} {C['m']}ПОГОДА:{C['reset']} {C['g']}{weather:<10}{C['reset']} {C['m']}АПТАЙМ:{C['reset']} {C['g']}{u}{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ЯДРО:{C['reset']} {C['g']}{k:<35}{C['reset']} {C['m']}ДО ПОЛУНОЧИ:{C['reset']} {C['g']}{midnight}{C['reset']}")
    print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ХОСТ:{C['reset']} {C['g']}{hostname:<12}{C['reset']} {C['m']}МОДЕЛЬ:{C['reset']} {C['g']}{model:<20}{C['reset']} {C['m']}IP:{C['reset']} {C['g']}{lip:<16}{C['reset']} {C['y']}({ssid}){C['reset']} {C['m']}| ВНЕШН.:{C['reset']} {C['g']}{eip}{C['reset']}")
    print(f"{C['dim']}│ {C['m']}WI-FI:{C['reset']} {C['g']}{wifi_signal:<10}{C['reset']} {C['m']}ОПЕРАТОР:{C['reset']} {C['g']}{carrier:<15}{C['reset']} {C['m']}АУДИТ:{C['reset']} {C['g']}{net_summary}{C['reset']}")
    print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ОЗУ:{C['reset']} {colorize(mem)}{progress_bar(mem)}{C['reset']} {C['g']}{mem}{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ДИСК:{C['reset']} {colorize(disk)}{progress_bar(disk)}{C['reset']} {C['g']}{disk}{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ЧАСТОТА:{C['reset']} {C['g']}{cpu_freq:<10}{C['reset']} {C['m']}ЯДРА:{C['reset']} {C['g']}{cpu_cores:<6}{C['reset']} {C['m']}ПИНГ:{C['reset']} {C['g']}{ping}{C['reset']}")
    print(f"{C['dim']}│ {C['m']}ПОДКАЧКА:{C['reset']} {C['g']}{swap:<20}{C['reset']}")
    if not hide_battery:
        batt = get_battery()
        if batt:
            perc = batt.get('percentage')
            if perc is not None:
                print(f"{C['dim']}│ {C['m']}БАТАРЕЯ:{C['reset']} {C['g']}{perc}%{C['reset']}")
    
    if processes:
        print(f"{C['dim']}│ {C['m']}ТОП ПРОЦЕССОВ:{C['reset']}")
        for i, (pid, cpu, mem, name) in enumerate(processes):
            print(f"{C['dim']}│   {C['g']}{i+1}. {C['w']}{pid:<6} {C['g']}{cpu:>6}%{C['reset']} {C['g']}{mem:>6}%{C['reset']} {C['c']}{name}{C['reset']}")
    print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
    print(f"{C['dim']}│ {C['m']}СЕССИЯ:{C['reset']} {C['g']}{s_time:<10}{C['reset']} {C['m']}РЕЖИМ:{C['reset']} {C['g']}{eco_label} ({sleep_time_val}c){C['reset']}")
    print(f"{C['dim']}│ {C['bold']}Нажми {C['r']}Ctrl+C{C['reset']} для выхода, {C['r']}T{C['reset']}+Enter для темы, {C['r']}P{C['reset']}+Enter для диспетчера, {C['r']}K{C['reset']}+PID+Enter для убийства{C['reset']}")
    print(f"{C['b']}└────────────────────────────────────────────────────────────────────────────┘{C['reset']}")

def draw_process_mode():
    processes = get_top_processes(20)
    if not processes:
        print(f"{C['r']}[!] Не удалось получить список процессов{C['reset']}")
    else:
        print(f"{C['b']}┌────────────────────────────────────────────────────────────────────────────┐{C['reset']}")
        print(f"{C['b']}│{C['bold']} {C['m']}[SYS] SWILL Task Manager (v3.6) - Расширенный список процессов{C['reset']}  {C['b']}│{C['reset']}")
        print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
        print(f"{C['dim']}│ {C['y']}PID   %CPU   %MEM   ИМЯ ПРОЦЕССА{C['reset']}")
        print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
        for pid, cpu, mem, name in processes:
            color = colorize_process(cpu, mem)
            print(f"{C['dim']}│ {C['w']}{pid:<6} {color}{cpu:>6}%{C['reset']} {color}{mem:>6}%{C['reset']} {C['c']}{name:<30}{C['reset']}")
        print(f"{C['b']}├────────────────────────────────────────────────────────────────────────────┤{C['reset']}")
        print(f"{C['dim']}│ {C['bold']}Нажми {C['r']}Q{C['reset']}+Enter для выхода из диспетчера, {C['r']}K{C['reset']}+PID+Enter для убийства{C['reset']}")
        print(f"{C['b']}└────────────────────────────────────────────────────────────────────────────┘{C['reset']}")

parser = argparse.ArgumentParser()
parser.add_argument("--interval", type=int, default=CONFIG["normal_interval"])
parser.add_argument("--eco", type=int, default=CONFIG["eco_interval"])
parser.add_argument("--hide-battery", action="store_true")
parser.add_argument("--hide-gps", action="store_true")
args = parser.parse_args()

try:
    sys.stdout.write('\033[?25l')
    while True:
        sys.stdout.write('\033[2J\033[3J\033[H')
        batt = get_battery()
        perc = batt.get('percentage') if batt else None
        sleep_time = args.eco if (perc is not None and perc < 50) else args.interval
        eco = "[PWR] Эконом" if sleep_time == args.eco else "[PWR] Обычный"
        if PROCESS_MODE:
            draw_process_mode()
        else:
            draw_normal_mode(eco, sleep_time, args.hide_battery, args.hide_gps)
        rlist, _, _ = select.select([sys.stdin], [], [], 0.05)
        if rlist:
            cmd = sys.stdin.readline().strip().lower()
            if cmd == 't' and not PROCESS_MODE:
                if CURRENT_THEME == 'pro':
                    set_theme('hacker')
                elif CURRENT_THEME == 'hacker':
                    set_theme('kill')
                else:
                    set_theme('pro')
                continue
            elif cmd == 'p':
                PROCESS_MODE = not PROCESS_MODE
                continue
            elif cmd == 'q' and PROCESS_MODE:
                PROCESS_MODE = False
                continue
            elif cmd.startswith('k '):
                parts = cmd.split()
                if len(parts) == 2 and parts[1].isdigit():
                    pid = int(parts[1])
                    result = kill_process(pid)
                    print(f"\n{C['y']}[*] {result}{C['reset']}")
                    time.sleep(0.3)
                    continue
        time.sleep(0.5 if PROCESS_MODE else sleep_time)
except KeyboardInterrupt:
    sys.stdout.write('\033[0m\033[?25h')
    print()
    print(f"{C['b']}┌────────────────────────────────────────────────────────────────────────────┐{C['reset']}")
    print(f"{C['b']}│ {C['reset']}{C['bold']}[SYS] Монитор остановлен. До новых встреч!{C['reset']}    {C['b']}│{C['reset']}")
    print(f"{C['b']}└────────────────────────────────────────────────────────────────────────────┘{C['reset']}")
    print()
    sys.exit(0)
