# Домашнее задание к занятию «Защита сети» — «Горячев Павел»

---

## Стенд

| Роль | ВМ | ОС | IP-адрес |
|---|---|---|---|
| Атакующая система | `kali-linux-2026.4-virtualbox-amd64` | Kali Linux Rolling 2026.4 | `192.168.56.102` |
| Защищаемая система | `ubuntu-24.04-target` | Ubuntu Server 24.04.3 LTS | `192.168.56.101` |

Обе виртуальные машины запущены в VirtualBox и подключены к одной сети host-only `192.168.56.0/24`. Дополнительно у каждой ВМ есть NAT-адаптер для доступа в интернет при установке пакетов.

На защищаемой ВМ установлены и запущены:

- **Suricata 7.0.3** — IDS, прослушивает интерфейс `enp0s8` (сеть `192.168.56.0/24`), правила ET Open загружены через `suricata-update` (53 791 включённое правило);
- **Fail2Ban 1.0.2** — включён jail `sshd`, banaction `nftables`, backend `systemd`;
- **OpenSSH Server 9.6p1**.

Для корректного определения атак в Suricata заданы переменные:

```yaml
HOME_NET: "[192.168.56.101]"
EXTERNAL_NET: "!$HOME_NET"
```

Таким образом, защищаемая ВМ считается `HOME_NET`, а трафик с Kali (`192.168.56.102`) — внешним.

---

## Задание 1

### Сканирование Nmap

Из Kali выполнены команды:

```bash
sudo nmap -sA 192.168.56.101
sudo nmap -sT 192.168.56.101
sudo nmap -sS 192.168.56.101
sudo nmap -sV 192.168.56.101
```

![Результаты сканирования Nmap из Kali](img/13-03/kali_nmap.png)

### Результаты разведки

| Команда | Результат |
|---|---|
| `nmap -sA` | Все 1000 TCP-портов в состоянии `unfiltered (reset)`: ACK-сканирование не определяет открытые порты, но показывает, что фильтрации пакетов нет |
| `nmap -sT` | `22/tcp open ssh`, остальные 999 портов `closed (conn-refused)` |
| `nmap -sS` | `22/tcp open ssh`, остальные 999 портов `closed (reset)` |
| `nmap -sV` | `22/tcp open ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 (Ubuntu Linux; protocol 2.0)`, ОС Linux |

Итог: на защищаемой системе из сети доступна только служба SSH на порту `22/tcp`.

### События Suricata

Во время сканирования Suricata зафиксировала **13 алертов** с источника `192.168.56.102` (`fast.log`):

```text
08:40:12.719424  [1:2010937:3] ET SCAN Suspicious inbound to mySQL port 3306      192.168.56.102 -> 192.168.56.101:3306
08:40:12.770150  [1:2010936:3] ET SCAN Suspicious inbound to Oracle SQL port 1521  192.168.56.102 -> 192.168.56.101:1521
08:40:12.771455  [1:2010935:3] ET SCAN Suspicious inbound to MSSQL port 1433      192.168.56.102 -> 192.168.56.101:1433
08:40:12.785025  [1:2010939:3] ET SCAN Suspicious inbound to PostgreSQL port 5432  192.168.56.102 -> 192.168.56.101:5432
08:40:12.788928  [1:2002910:6] ET SCAN Potential VNC Scan 5800-5820               192.168.56.102 -> 192.168.56.101:5800
08:40:13.450351  [1:2010937:3] ET SCAN Suspicious inbound to mySQL port 3306      192.168.56.102 -> 192.168.56.101:3306
08:40:13.464043  [1:2010935:3] ET SCAN Suspicious inbound to MSSQL port 1433      192.168.56.102 -> 192.168.56.101:1433
08:40:13.477065  [1:2010936:3] ET SCAN Suspicious inbound to Oracle SQL port 1521  192.168.56.102 -> 192.168.56.101:1521
08:40:13.515505  [1:2010939:3] ET SCAN Suspicious inbound to PostgreSQL port 5432  192.168.56.102 -> 192.168.56.101:5432
08:40:14.322531  [1:2010937:3] ET SCAN Suspicious inbound to mySQL port 3306      192.168.56.102 -> 192.168.56.101:3306
08:40:14.337538  [1:2010935:3] ET SCAN Suspicious inbound to MSSQL port 1433      192.168.56.102 -> 192.168.56.101:1433
08:40:14.364151  [1:2010936:3] ET SCAN Suspicious inbound to Oracle SQL port 1521  192.168.56.102 -> 192.168.56.101:1521
08:40:14.382109  [1:2010939:3] ET SCAN Suspicious inbound to PostgreSQL port 5432  192.168.56.102 -> 192.168.56.101:5432
```

Сводка алертов в `eve.json`:

| Кол-во | SID | Сигнатура |
|---:|---|---|
| 3 | 2010937 | ET SCAN Suspicious inbound to mySQL port 3306 |
| 3 | 2010936 | ET SCAN Suspicious inbound to Oracle SQL port 1521 |
| 3 | 2010935 | ET SCAN Suspicious inbound to MSSQL port 1433 |
| 3 | 2010939 | ET SCAN Suspicious inbound to PostgreSQL port 5432 |
| 1 | 2002910 | ET SCAN Potential VNC Scan 5800-5820 |

![События Suricata по сканированию и атаке SSH](img/13-03/ubuntu_suricata.png)

### События Fail2Ban

За время сканирования Fail2Ban событий не зафиксировал:

```text
Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  |- Total failed:     0
|  `- Journal matches:  _SYSTEMD_UNIT=sshd.service + _COMM=sshd
`- Actions
   |- Currently banned:  0
   |- Total banned:      0
   `- Banned IP list:
```

### Комментарий

- Nmap выявил единственную доступную службу — SSH на порту 22.
- Сигнатуры `ET SCAN` сработали на попытки подключения к характерным портам баз данных (MySQL 3306, MSSQL 1433, Oracle 1521, PostgreSQL 5432) и VNC (5800–5820), которые Nmap перебирает в стандартном наборе из 1000 портов. Большинство алертов относится к сканированиям с установкой TCP-соединения или SYN (`-sT`, `-sS`, `-sV`).
- ACK-сканирование (`-sA`) не создаёт новых соединений и не содержит SYN, поэтому не вызвало этих сигнатур; при этом оно показало отсутствие фильтрации (`unfiltered`, ответы `RST`).
- Fail2Ban не предназначен для обнаружения сканирования портов: он анализирует журнал `sshd` на предмет неудачных попыток аутентификации. Во время Nmap-сканирования таких попыток не было, поэтому бан не сформировался — это ожидаемое поведение.
- Suricata зафиксировала факт разведки сети, но её алерты не блокируют трафик (IDS работает в режиме обнаружения).

---

## Задание 2

### Подготовка словарей Hydra

В Kali созданы файлы `users.txt` и `pass.txt`:

```text
=== users.txt ===
admin
root
student
ubuntu

=== pass.txt ===
123456
password
qwerty
letmein
```

Для проверки защиты использовались заведомо неверные пароли (в том числе для существующего пользователя `student`), чтобы продемонстрировать срабатывание Fail2Ban до подбора корректного пароля.

### Настройка защиты SSH в Fail2Ban

В файле `/etc/fail2ban/jail.conf` в секции `[sshd]` установлено:

```ini
[sshd]
enabled = true
```

Фактически применены настройки:

- `maxretry = 5`;
- `findtime = 600` (10 минут);
- `bantime = 600` (10 минут);
- `banaction = nftables`;
- `backend = systemd`.

### Запуск Hydra

Команда:

```bash
hydra -L users.txt -P pass.txt 192.168.56.101 ssh
```

Вывод Hydra:

```text
Hydra v9.7 (c) 2023 by van Hauser/THC & David Maciejak

Hydra starting at 2026-12-30 03:40:51
[WARNING] Many SSH configurations limit the number of parallel tasks, it is recommended to reduce the tasks: use -t 4
[DATA] max 16 tasks per 1 server, overall 16 tasks, 16 login tries (l:4/p:4), ~1 try per task
[DATA] attacking ssh://192.168.56.101:22/
1 of 1 target completed, 0 valid password found
Hydra finished at 2026-12-30 03:40:56
```

![Запуск Hydra из Kali](img/13-03/kali_hydra.png)

### События Fail2Ban

Fail2Ban зафиксировал неудачные попытки аутентификации и заблокировал IP атакующей ВМ:

```text
2026-12-30 08:40:52,027 fail2ban.filter  [3656]: INFO    [sshd] Found 192.168.56.102 - 2026-12-30 08:40:51
2026-12-30 08:40:52,420 fail2ban.filter  [3656]: INFO    [sshd] Found 192.168.56.102 - 2026-12-30 08:40:52
2026-12-30 08:40:52,421 fail2ban.filter  [3656]: INFO    [sshd] Found 192.168.56.102 - 2026-12-30 08:40:52
...
2026-12-30 08:40:52,715 fail2ban.actions [3656]: NOTICE  [sshd] Ban 192.168.56.102
```

Статус jail после атаки:

```text
Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  |- Total failed:     20
|  `- Journal matches:  _SYSTEMD_UNIT=sshd.service + _COMM=sshd
`- Actions
   |- Currently banned:  1
   |- Total banned:      1
   `- Banned IP list:    192.168.56.102
```

Правило блокировки в nftables:

```text
table inet f2b-table {
    set addr-set-sshd {
        type ipv4_addr
        elements = { 192.168.56.102 }
    }

    chain f2b-chain {
        type filter hook input priority filter - 1; policy accept;
        tcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable
    }
}
```

Проверка с Kali после бана:

```text
$ ssh -i ~/.ssh/id_ed25519 student@192.168.56.101 hostname
ssh: connect to host 192.168.56.101 port 22: Connection refused
```

![Fail2Ban: статус jail, бан IP и правило nftables](img/13-03/ubuntu_f2b.png)

### События Suricata

Suricata зафиксировала SSH-активность Hydra: **18 событий `ssh`**, **17 алертов** и **6 событий `anomaly`** в `eve.json`:

```text
08:40:51.589889  [1:2001219:20] ET SCAN Potential SSH Scan                                  192.168.56.102 -> 192.168.56.101:22
08:40:51.950685  [1:2260002:1]  SURICATA Applayer Detect protocol only one direction       192.168.56.101 -> 192.168.56.102:56946
08:40:51.951206  [1:2260002:1]  SURICATA Applayer Detect protocol only one direction       192.168.56.101 -> 192.168.56.102:56966
08:40:51.962998  [1:2260002:1]  SURICATA Applayer Detect protocol only one direction       192.168.56.101 -> 192.168.56.102:56988
08:40:57.010780  [1:2210054:1]  SURICATA STREAM excessive retransmissions                     192.168.56.102 -> 192.168.56.101:22
08:40:57.012263  [1:2210054:1]  SURICATA STREAM excessive retransmissions                     192.168.56.102 -> 192.168.56.101:22
08:40:58.673208  [1:2210054:1]  SURICATA STREAM excessive retransmissions                     192.168.56.102 -> 192.168.56.101:22
... (всего 13 алертов excessive retransmissions)
```

Пример события `ssh` в `eve.json`:

```json
{
  "timestamp": "2026-12-30T08:40:51.600199+0000",
  "event_type": "ssh",
  "src_ip": "192.168.56.102",
  "src_port": 56846,
  "dest_ip": "192.168.56.101",
  "dest_port": 22,
  "proto": "TCP",
  "ssh": {
    "client": { "proto_version": "2.0", "software_version": "libssh_0.12.2" },
    "server": { "proto_version": "2.0", "software_version": "OpenSSH_9.6p1" }
  }
}
```

Сводка алертов Suricata на этапе Hydra:

| Кол-во | SID | Сигнатура |
|---:|---|---|
| 1 | 2001219 | ET SCAN Potential SSH Scan |
| 3 | 2260002 | SURICATA Applayer Detect protocol only one direction |
| 13 | 2210054 | SURICATA STREAM excessive retransmissions |

### Комментарий

- Hydra выполнила 16 попыток входа (4 пользователя × 4 пароля) за 5 секунд; валидный пароль не найден.
- Fail2Ban анализирует журнал `sshd` через systemd backend: после 5 неудачных попыток в течение `findtime` он заблокировал `192.168.56.102` на 600 секунд правилом nftables. Новые SSH-подключения с Kali стали отклоняться (`Connection refused`).
- Suricata обнаружила характерную для Hydra активность: множественные SSH-подключения от `libssh_0.12.2`, алерт `ET SCAN Potential SSH Scan`, односторонние SSH-сессии (после бана часть соединений не получила ответа) и повторные ретрансмиссии пакетов. Поскольку SSH-трафик зашифрован, IDS видит только метаданные соединений и баннеры, но не передаваемые пароли; именно поэтому для блокировки подбора используется Fail2Ban, анализирующий события аутентификации `sshd`.
- Из-за 16 параллельных SSH-соединений Hydra у `sshd` временно сработал штатный лимит `MaxStartups` (`Exceeded MaxStartups`), который прошёл после истечения `LoginGraceTime`. В реальной эксплуатации стоит ограничивать параллельность (`hydra -t 4`) или настраивать `MaxStartups`/`PerSourceMaxStartups`.
- Совместное использование Suricata и Fail2Ban обеспечивает обнаружение разведки и сетевых аномалий и автоматическую блокировку подбора паролей SSH.
