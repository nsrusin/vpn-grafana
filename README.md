## VPN monitoring (Ansible)

Централизованный мониторинг двух VPN-серверов (Amnezia):

| Хост | Роль |
|------|------|
| **nl4** (`nl4.neckit.ru`) | Prometheus + Grafana + Node Exporter + **HTTPS nginx** |
| **nj** (`nj.neckit.ru`) | только Node Exporter |

Prometheus на nl4 собирает метрики с обоих серверов. В Grafana на дашборде выбирается VPN-хост (переменная **VPN host**).

Node Exporter — CPU, RAM, disk, load и **нагрузка на сетевые интерфейсы**. Amnezia-контейнеры не трогаются.

### Требования

- Ansible 2.14+
- Коллекции: `community.docker`, `community.general`
- С nl4 до nj должен быть доступен порт **9100** (node_exporter)

```bash
cd /root/git/others/vpn-grafana
ansible-galaxy collection install -r requirements.yml
```

### Секреты

SSH-пароли и пароли Grafana/Prometheus — в `inventory/group_vars/all/vault.yml` (Ansible Vault).

Файл с паролем от vault: `.vp` (в `.gitignore`).

```bash
ansible-vault edit inventory/group_vars/all/vault.yml --vault-password-file .vp
```

### Деплой

```bash
cd /root/git/others/vpn-grafana
ansible-galaxy collection install -r requirements.yml
ansible-playbook site.yml -i inventory/hosts.yml --vault-password-file .vp
```

Только node_exporter на агентах:

```bash
ansible-playbook site.yml -i inventory/hosts.yml --vault-password-file .vp --tags node_exporter --limit nj
```

В конце плейбука на **nl4** выводятся URL и учётные данные Grafana/Prometheus.

Grafana доступна по **https://nl4.neckit.ru/** (универсальный образ `s1ncher/nginx-proxy:1.31.1` + конфиги роли `nginx_proxy` в `/opt/nginx-proxy/`). Сборка образа — `/root/git/others/nginx-proxy`.

### Порты

| Сервис | Где | Порт |
|--------|-----|------|
| Grafana (HTTPS) | nl4 | 443 → localhost:3000 |
| Grafana (direct) | nl4 | 3000 |
| Prometheus | nl4 | 9090 |
| Node Exporter | nl4, nj | 9100 |
| HTTP (ACME redirect) | nl4 | 80 |

### Структура

```
inventory/hosts.yml     — группы vpn (nl4, nj) и monitoring (nl4)
roles/monitoring/       — OS update, Docker, node_exporter / stack
roles/nginx_proxy/      — HTTPS для Grafana: user_conf.d + stream.d на nl4
site.yml                — точка входа
```
