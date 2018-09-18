import ConfigParser
import copy
import json
import log
import os
import time
import traceback

from cps_base import cps_passwd_util
from cps_base.cpsconstant import CPSConstant
from cps_base.httpuils import HTTPClient
from upg_server.script.script_base import ScriptProcessBase


SYS_CFG_FILE = "/etc/huawei/fusionsphere/cfg/sys.ini"
NETPOLICY_FILE = "/etc/huawei/fusionsphere/cfg/netpolicy.json"
STATUS_URI = "/cps/v1/config/effect/status"


class CPSNetMngr(object):
    SYS_SEC_NET_MNGR = "internal_base"
    SYS_KEY_KNOW_IP_POOL = "known_ip_pool"

    IP_POLICY = "ippolicy"
    SERVICES_IP_POLICY = "servicesippolicy"

    VMAC_POLICY = "vmacpolicy"
    SWIFT_SEC = "swift_proxy"
    SWIFT_KEY = "uri"

    def __init__(self, sysfile, netpolicyfile):
        log.error("cps net manager in")

        result1 = os.path.isfile(sysfile)
        result2 = os.path.isfile(netpolicyfile)
        self.init = False
        if not result1 or not result2:
            log.error("sysfile or netpolicyfile not exist! sysfile: " +
                      sysfile + " netpolicyfile: " + netpolicyfile)
            return

        index = '-'
        self.sysIniConf = ConfigParser.RawConfigParser()
        self.sysIniConf.read(sysfile)
        ipRange = self.sysIniConf.get(
            self.SYS_SEC_NET_MNGR, self.SYS_KEY_KNOW_IP_POOL)
        self.ipHead = ipRange[:ipRange.find(index)]

        with open(netpolicyfile, 'r') as fp:
            content = fp.read()
            data = json.loads(content)
            try:
                self.ipPolicy = data[self.IP_POLICY]
                self.vmacPolicy = data[self.VMAC_POLICY]
                self.servicesIpPolicy = self.ipPolicy[self.SERVICES_IP_POLICY]
            except Exception as e:
                log.error(e)
                log.error("get policy failed!")
                return
        self.init = True

    def getSwiftProxyUri(self):
        if not self.init:
            log.error("init failed! please init")
            return
        return self.sysIniConf.get(self.SWIFT_SEC, self.SWIFT_KEY)

    def getServicesIpPolicy(self, sec, key):
        log.error("services ip policy in! sec: " + sec + " key: " + key)
        if not self.init:
            log.error("init failed! please init")
            return
        if sec not in self.servicesIpPolicy:
            log.error(sec + " has not exist")
            return
        content = self.servicesIpPolicy[sec]
        if key not in content:
            log.error(key + " has not exist")
            return
        return content[key]

    def getIp(self, ipdata):
        if not self.init:
            log.error("init failed! please init")
            return
        lst = self.ipHead.split('.')
        if len(lst) != 4:
            return
        sec1 = int(lst[0]) + int(ipdata) / 0xff / 0xff / 0xff
        sec2 = int(lst[1]) + int(ipdata) / 0xff / 0xff
        sec3 = int(lst[2]) + int(ipdata) / 0xff
        sec4 = int(lst[3]) + int(ipdata) % 0xff
        ip = "%s.%s.%d.%d" % (sec1, sec2, sec3, sec4)
        return ip


class UrlRequest(object):
    GET = "get"
    PUT = "put"
    POST = "post"
    DELETE = "delete"

    def __init__(self, str_url):
        self.str_url = str_url

    @staticmethod
    def dealSenseMsg_with_dic(body_dic):
        def findSenseKey(key):
            key = str(key).lower()
            keyList = ['key', 'password', 'certfile', 'connection', 'secret',
                       'passwd', 'pwd', 'private']

            for item_key in keyList:
                if key.find(item_key) > -1:
                    return True

            return False

        def deal(dic_temp):
            for item_key in dic_temp:
                if isinstance(type(dic_temp[item_key]), type({})):
                    dic_1 = dic_temp[item_key]
                    deal(dic_1)
                elif isinstance(type(dic_temp[item_key]), type([])):
                    for item in dic_temp[item_key]:
                        if not isinstance(type(item), type({})):
                            break
                        deal(item)
                elif findSenseKey(item_key):
                    dic_temp[item_key] = '*****'

        if not body_dic:
            return ""
        elif not isinstance(type(body_dic), type({})):
            try:
                dic = json.loads(body_dic)
            except Exception:
                return body_dic
        else:
            dic = copy.deepcopy(body_dic)
        deal(dic)
        return dic

    def httpRequestByIp(self, method, ip, port, path, headers={}, body={},
                          timeout=None):
        log.info("enter : method=%s ,ip=%s, port=%s, path=%s, body=%s}, "
                 "timeout=%s" % (method, ip, port, path,
                                 UrlRequest.dealSenseMsg_with_dic(body),
                                 timeout))
        try_times = 3
        kwargs_1 = {}
        kwargs_2 = {}
        if body:
            kwargs_1[HTTPClient.KEY_BODY] = body
            kwargs_2[HTTPClient.KEY_BODY] = body
        if timeout:
            kwargs_1[HTTPClient.KEY_TIMEOUT] = timeout
            kwargs_2[HTTPClient.KEY_TIMEOUT] = timeout
        if headers:
            kwargs_1["headers"] = headers
            kwargs_2["headers"] = headers

        ssl_verify_enable = False
        log.warning("ssl_verify_enable is %s" % ssl_verify_enable)
        if ssl_verify_enable:
            kwargs_2[HTTPClient.KEY_VERIFY] = CPSConstant.SERVER_CA_CRT
        else:
            kwargs_2[HTTPClient.KEY_VERIFY] = False

        respone = None

        for i in range(0, try_times, 1):
            try:
                respone = HTTPClient.requestByIp(True, method, ip, port,
                                                 path, **kwargs_2)
                break
            except Exception:
                log.error("try https failed: raise exception: %s" %
                          traceback.format_exc())

            time.sleep(1)
            try:
                respone = HTTPClient.requestByIp(False, method, ip, port,
                                                 path, **kwargs_1)
                break
            except Exception:
                log.error("try http failed: raise exception: %s" %
                          traceback.format_exc())

        if i >= try_times:
            raise Exception("CPSStarterBase :http request failed ."
                            "Max retries exceeded ")

        return respone

    def json_request(self, method, ip, port, uri, dict_body={}, timeout=30):
        try:
            log.info('method is %s, httpGetFromServer : ip=%s,port=%s, '
                     'uri=%s.' % (method, ip, port, uri))
            user, passwd = cps_passwd_util.CPSPasswdUtil.get_passwd_frm_sys()
            headers = {"Content-type": "application/json",
                       "X-Auth-User": user, "X-Auth-Password": passwd}
            response = self.httpRequestByIp(
                method, ip, port, uri, headers, dict_body, timeout)
            retcode = response.status_code
            if 200 <= retcode <= 300:
                content = response.content
                log.info("response.content=%s" %
                         UrlRequest.dealSenseMsg_with_dic(content))
                return 0, json.loads(content)

            else:
                log.error(" get status error " + str(retcode))
                print(response.content)
                return 1, response.content
        except Exception:
            log.error(" http post failed:%s" % str(traceback.format_exc()))
            return 1, None


class CpsService(object):
    def __init__(self):
        ip, port, str_cpsserver = self._get_cps_server_ip_port()
        cps_rest_url = "https://" + str_cpsserver
        self.rest_provider = UrlRequest(cps_rest_url)
        self._request_ex = self._request
        self.ip = ip
        self.port = port

    def _get_cps_server_ip_port(self):
        netMngr = CPSNetMngr(SYS_CFG_FILE, NETPOLICY_FILE)
        floatIp = netMngr.getServicesIpPolicy("cps-server", "floatingip")
        serverPort = netMngr.getServicesIpPolicy("cps-server", "fixedipport")
        cpsServerPort = serverPort.split(":")[0]
        str_cpsserver = "%s:%s" % (netMngr.getIp(floatIp), cpsServerPort)
        log.info("str_cpsserver is %s" % str_cpsserver)
        return netMngr.getIp(floatIp), cpsServerPort, str_cpsserver

    def _request(self, method, uri, dict_body, raise_exec=True, timeout=30):
        response_code, body = self.rest_provider.json_request(method, self.ip,
                                                              self.port,
                                                              uri,
                                                              dict_body,
                                                              timeout)
        if response_code != 0:
            log.info("Request to cps error, url: %s, code: %s, body: %s " %
                     (uri, response_code, body))
            raise Exception('Request cps error!')
        return response_code, body

    def get_effect_status(self, host_list):
        body = {"hosts": host_list}
        code, body = self._request(
            UrlRequest.GET, STATUS_URI, body, timeout=300)
        return body

    def do_cps_commit(self):
        url = "/cps/v1/commit"
        body = {"timeout": 1}
        res_code, res_body = self._request(UrlRequest.POST, url, body)
        return res_code, res_body

    def do_get_vrouter01_hosts(self):
        url = "/cps/v1/instances?service=vrouter&template=" \
              "neutron-vrouter01"
        body = {"timeout": 1}
        res_code, res_body = self._request(UrlRequest.GET, url, body)
        return res_code, res_body

    def do_get_resgrp_list(self):
        url = "/cps/v1/hostcfg/resgrp-define?commit_state=commited"
        body = {"timeout": 1}
        res_code, res_body = self._request(UrlRequest.GET, url, body)
        return res_code, res_body

    def do_get_resgrp_info(self, vrouter01_resgrp_name):
        url = "/cps/v1/hostcfg/resgrp-define/types/%s?commit_state=" \
              "commited" % vrouter01_resgrp_name
        body = {"timeout": 1}
        res_code, res_body = self._request(UrlRequest.GET, url, body)
        return res_code, res_body

    def do_update_resgrp_cpu_num(self, vrouter01_resgrp_name):
        url = "/cps/v1/hostcfg/resgrp-define/types/%s/items/resgroup"\
              % vrouter01_resgrp_name
        body = {"name": "FSP_agent", "cpu": "0", "timeout": 1}
        res_code, res_body = self._request(UrlRequest.POST, url, body)
        return res_code, res_body


class NeutronVrouter01Script(ScriptProcessBase):

    def __init__(self, environ):
        log.info('enter NeutronVrouter01Script process')
        ScriptProcessBase.__init__(self, environ)
        self.retry_times = 3
        self.update_retry_times = 30
        self.vrouter01_hostids = []
        self.vrouter01_resgrp_name = ""
        self.cpu_num_of_FSP_agent = 0

    def process_pre(self):
        if self.action == 'upgrade':
            # get the hostids vrouter01 runs on
            for i in range(0, self.retry_times):
                res_code, res_body = CpsService().do_get_vrouter01_hosts()
                if res_code:
                    if i == self.retry_times - 1:
                        raise Exception("do_get_vrouter01_hosts failed! "
                                        "detail: %s", res_body)
                    log.error("something error occurred when do_get_vrouter01_"
                              "hosts, the detail is : %s, retry!", res_body)
                    continue
                instance_list = res_body.get("instances", [])
                for j in range(0, len(instance_list)):
                    self.vrouter01_hostids.append(
                            instance_list[j]["runsonhost"])
                break

            if not self.vrouter01_hostids:
                log.info("no vrouter01 host exists!")
                return

            # get the list of type='resgrp-define'
            for i in range(0, self.retry_times):
                res_code1, res_body1 = CpsService().do_get_resgrp_list()
                if res_code1:
                    if i == self.retry_times - 1:
                        raise Exception("do_get_resgrp_list failed! "
                                        "detail: %s", res_body1)
                    log.error("something error occurred when do_get_resgrp_"
                              "list, the detail is : %s, retry!", res_body1)
                    continue
                resgrp_list = res_body1.get("hostcfg", [])
                for m in range(0, len(resgrp_list)):
                    hosts = resgrp_list[m].get("hosts", {})
                    hostids = hosts.get("hostid", [])
                    if hostids:
                        if self.vrouter01_hostids[0] in hostids:
                            self.vrouter01_resgrp_name = resgrp_list[m]["name"]
                            break
                break

            if not self.vrouter01_resgrp_name:
                log.info("no resgroup of vrouter01 exists!")
                return

            # get the info of the resgroup of vrouter01
            for i in range(0, self.retry_times):
                res_code2, res_body2 = \
                    CpsService().do_get_resgrp_info(self.vrouter01_resgrp_name)
                if res_code2:
                    if i == self.retry_times - 1:
                        raise Exception("do_get_resgrp_info failed! "
                                        "detail: %s", res_body2)
                    log.error("something error occurred when do_get_resgrp_"
                              "info, the detail is : %s, retry!", res_body2)
                    continue
                resgroup_info_list = res_body2.get("resgroup", [])
                for k in range(0, len(resgroup_info_list)):
                    if resgroup_info_list[k].get("name", "") == "FSP_agent":
                        self.cpu_num_of_FSP_agent = \
                            resgroup_info_list[k].get("cpu", {}).get("core", 0)
                        break
                break

            # update the cpu number of FSP_agent to 0
            for i in range(0, self.update_retry_times):
                if self.cpu_num_of_FSP_agent:
                    try:
                        res_code3, res_body3 = \
                            CpsService().do_update_resgrp_cpu_num(
                                    self.vrouter01_resgrp_name)
                        if res_code3:
                            if i == self.update_retry_times - 1:
                                raise Exception("do_update_resgrp_cpu_num "
                                                "failed! detail: %s",
                                                res_body3)
                            log.error("something error occurred when "
                                      "do_update_resgrp_cpu_num, the detail "
                                      "is : %s, retry!", res_body3)
                            time.sleep(60)
                            continue
                    except Exception as e:
                        if i == self.update_retry_times - 1:
                            raise Exception("do_update_resgrp_cpu_num "
                                            "failed! detail: %s", e)
                        log.error("something error occurred when "
                                  "do_update_resgrp_cpu_num, the detail "
                                  "is : %s, retry!", e)
                        time.sleep(60)
                        continue
                    try:
                        res_code4, res_body4 = CpsService().do_cps_commit()
                        if res_code4:
                            if i == self.update_retry_times - 1:
                                raise Exception("do_cps_commit failed! "
                                                "detail: %s", res_body4)
                            log.error("something error occurred when "
                                      "do_cps_commit, the detail is : %s, "
                                      "retry!", res_body4)
                            time.sleep(60)
                            continue
                    except Exception as e:
                        if i == self.update_retry_times - 1:
                            raise Exception("do_cps_commit failed! "
                                            "detail: %s", e)
                        log.error("something error occurred when "
                                  "do_cps_commit, the detail is : %s, "
                                  "retry!", e)
                        time.sleep(60)
                        continue
                break