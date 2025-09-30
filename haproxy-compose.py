#!/usr/bin/env python3
import yaml
import os
import sys


def gen_backend_name(dir_name: str, service_name: str):
    if dir_name.strip() == service_name.strip():
        return dir_name.strip()
    return f'{dir_name.strip()}.{service_name.strip()}'


def parse_single_file(compose_file):
    http_backend_tmpl = '''
backend __backend_name__
    mode http
    acl use_cf req.hdr(CF-Connecting-IP) -m found
    http-request add-header x-haproxy-ip %[req.hdr(CF-Connecting-IP)] if use_cf
    http-request add-header x-haproxy-ip %[src] if !use_cf

    http-request add-header x-real-ip %[req.hdr(CF-Connecting-IP)] if use_cf
    http-request add-header x-real-ip %[src] if !use_cf

    http-request add-header X-Forwarded-For %[req.hdr(CF-Connecting-IP)] if use_cf
    http-request add-header X-Forwarded-For %[src] if !use_cf
    http-request add-header X-Forwarded-Proto https
    __cust_param__
    server __backend_name__.srv0  __server_host__:__server_port__
'''

    tcp_backend_tmpl = '''
backend __backend_name__
        mode tcp
        server __backend_name__.srv0 __server_host__:__server_port__ alpn h2,http/1.1
'''

    http_proxy_backend_tmpl = '''
backend __backend_name__
        mode http
        acl use_cf req.hdr(CF-Connecting-IP) -m found
        http-request add-header x-haproxy-ip %[req.hdr(CF-Connecting-IP)] if use_cf
        http-request add-header x-haproxy-ip %[src] if !use_cf

        http-request add-header x-real-ip %[req.hdr(CF-Connecting-IP)] if use_cf
        http-request add-header x-real-ip %[src] if !use_cf

        http-request add-header X-Forwarded-For %[req.hdr(CF-Connecting-IP)] if use_cf
        http-request add-header X-Forwarded-For %[src] if !use_cf
        http-request add-header X-Forwarded-Proto https

        http-request set-header Host __proxy_host__
        http-request deny deny_status 403 if { path -i -m str / }
        __cust_param__
        server srv0 __proxy_host__:__proxy_port__ check ssl verify none resolvers dns
'''

    h2_proxy_backend_tmpl = '''
backend __backend_name__
        mode http
        __cust_param__
        server srv0 __server_host__:__server_port__ proto h2
    '''

    tcp_domain_str = []
    http_domain_str = []
    domain_str = []
    backend_result_str = []

    # print(compose_file)
    compose_file_yml_obj = yaml.safe_load(open(compose_file, 'r'))
    # print(compose_file_yml_obj['services'])
    # 解析yml Service
    for srv in compose_file_yml_obj['services']:
        service_obj = compose_file_yml_obj['services'][srv]
        # print(service_obj)
        template_file_body = ''
        try:
            tp = service_obj['type']
            # print(f'{compose_file} - {tp}')
            try:
                domain_item_list = service_obj['domain']
                # print(domain_item_list)
            except KeyError:
                domain_item_list = []
            if tp == 'http':
                try:
                    cust_param = service_obj['cust-param']
                except KeyError:
                    cust_param = []
                template_file_body = http_backend_tmpl \
                    .replace('__backend_name__', srv) \
                    .replace('__server_host__', str(service_obj['backend-host'])) \
                    .replace('__server_port__', str(service_obj['backend-port']))\
                    .replace('__cust_param__', '\n'.join(cust_param))
                for dom in domain_item_list:
                    domain_str.append(dom)
                    http_domain_str.append(f'{dom:50}\t{srv}')
            if tp == 'h2':
                try:
                    cust_param = service_obj['cust-param']
                except KeyError:
                    cust_param = []
                template_file_body = h2_proxy_backend_tmpl \
                    .replace('__backend_name__', srv) \
                    .replace('__server_host__', str(service_obj['backend-host'])) \
                    .replace('__server_port__', str(service_obj['backend-port']))\
                    .replace('__cust_param__', '\n'.join(cust_param))
                for dom in domain_item_list:
                    domain_str.append(dom)
                    http_domain_str.append(f'{dom:50}\t{srv}')
            if tp == 'tcp':
                template_file_body = tcp_backend_tmpl \
                    .replace('__backend_name__', srv) \
                    .replace('__server_host__', str(service_obj['backend-host'])) \
                    .replace('__server_port__', str(service_obj['backend-port']))
                for dom in domain_item_list:
                    # domain_str.append(dom)
                    tcp_domain_str.append(f'{dom:50}\t{srv}')
            if tp == 'proxy':
                try:
                    cust_param = service_obj['cust-param']
                except KeyError:
                    cust_param = []

                template_file_body = http_proxy_backend_tmpl \
                    .replace('__backend_name__', srv) \
                    .replace('__proxy_host__', str(service_obj['backend-host'])) \
                    .replace('__proxy_port__', str(service_obj['backend-port'])) \
                    .replace('__cust_param__', '\n'.join(cust_param))
                for dom in domain_item_list:
                    domain_str.append(dom)
                    http_domain_str.append(f'{dom:50}\t{srv}')

            backend_result_str.append(template_file_body)
        except Exception as exp:
            print(f'error - {exp}')
            continue

    tcp_domain_str.sort()
    http_domain_str.sort()
    domain_str.sort()
    return {
        "tcp": tcp_domain_str,
        "http": http_domain_str,
        "backend": backend_result_str,
        "domain": domain_str
    }
    pass


def walk_compose_dir(compose_file_folder_path):
    tcp_domain_str = []
    http_domain_str = []
    domain_str = []
    backend_result_str = []
    compose_file_name_list = os.listdir(compose_file_folder_path)
    for obj in compose_file_name_list:
        # print(obj)
        if not obj.endswith('haproxy-compose.yml'):
            # print(f'skip {obj}')
            continue
        compose_file = os.path.join(compose_file_folder_path, obj)

        loop_ret = parse_single_file(compose_file)
        # print(loop_ret)
        tcp_domain_str = tcp_domain_str + loop_ret['tcp']
        http_domain_str = http_domain_str + loop_ret['http']
        domain_str = domain_str + loop_ret['domain']
        backend_result_str = backend_result_str + loop_ret['backend']
    # for end

    tcp_domain_str.sort()
    http_domain_str.sort()
    domain_str.sort()
    pass

    return {
        "tcp": '\n'.join(tcp_domain_str),
        "http": '\n'.join(http_domain_str),
        "backend": '\n'.join(backend_result_str),
        "domain": '\n'.join(domain_str)
    }

def walk_docker_app_dir(app_dir):
    tcp_domain_str = []
    http_domain_str = []
    domain_str = []
    backend_result_str = []

    #region Logic
    app_dir_list = os.listdir(app_dir)
    for app_dir in app_dir_list:
        is_ignore_file = os.path.join(app_dir, 'haproxy-compose.ignore')
        if os.path.exists(is_ignore_file):
            continue
        compose_file = os.path.join(app_dir, 'haproxy-compose.yml')
        if os.path.exists(compose_file):
            loop_ret = parse_single_file(compose_file)

            tcp_domain_str = tcp_domain_str + loop_ret['tcp']
            http_domain_str = http_domain_str + loop_ret['http']
            domain_str = domain_str + loop_ret['domain']
            backend_result_str = backend_result_str + loop_ret['backend']
        pass # for app_dir in app_dir_list:
    #endregin

    tcp_domain_str.sort()
    http_domain_str.sort()
    domain_str.sort()

    return {
        "tcp": '\n'.join(tcp_domain_str),
        "http": '\n'.join(http_domain_str),
        "backend": '\n'.join(backend_result_str),
        "domain": '\n'.join(domain_str)
    }
    pass

def entry():
    if len(sys.argv) == 3:
        ret = walk_compose_dir(sys.argv[1])
        print(ret[sys.argv[2]], file=sys.stderr)


if __name__ == "__main__":
    entry()
    pass
