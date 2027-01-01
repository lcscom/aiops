"""2.59.0 시험용 FortiGate·NSX 응답(모두 합성 값) — 필드 모양은 공개 exporter 표본·Broadcom API 문서 기준"""
import json,time,random,http.server,threading
from urllib.parse import urlparse,parse_qs,unquote
NEED_EP=True; T0=time.time(); R=random.Random(3)
DST=["198.41.192.37","198.41.200.33","8.8.8.8","20.85.130.105","13.124.1.1","211.108.117.211","142.250.206.1","106.10.236.40"]; DC=["United States"]*4+["Korea, Republic of"]*2+["United States","Singapore"]
def ns(t): return int(t*1e9)
def log(i,**k):
    t=time.time()-i*20; return {"date":time.strftime("%Y-%m-%d",time.localtime(t)),"time":time.strftime("%H:%M:%S",time.localtime(t)),"eventtime":ns(t),"tz":"+0900","vd":"root","devid":"FGT61F","sessionid":90000+i,**k}
EXT=["45.77.10.4","185.220.101.5","77.88.1.9","103.21.4.4","91.92.3.3","41.217.25.35","62.100.50.50","14.176.82.76"]; CN=["United States","Germany","Russian Federation","China","Netherlands","Nigeria","Germany","Viet Nam"]
D=[log(i,logid="0000000013",type="traffic",subtype="forward",level="notice",srcip=EXT[i%8],srcport=40000+i,dstip="10.10.135.21",dstport=[22,445,3389,8080][i%4],proto=6,action="deny",policyid=0,srccountry=CN[i%8]) for i in range(60)]
I=[log(1,logid="0419016384",type="utm",subtype="ips",level="alert",severity="high",srcip=EXT[1],dstip="10.10.135.22",dstport=443,action="dropped",attack="Apache.Log4j.Error.Log.Remote.Code.Execution",attackid=51006,srccountry=CN[1]),
   log(2,logid="0419016384",type="utm",subtype="ips",level="alert",severity="medium",srcip=EXT[2],dstip="10.10.135.22",dstport=80,action="detected",attack="HTTP.URI.SQL.Injection",attackid=15621,srccountry=CN[2])]
V=[log(60*i,logid="010103994%d"%(7 if i%2 else 8),type="event",subtype="vpn",level="information",action="tunnel-up" if i%2 else "tunnel-down",tunneltype="ssl-tunnel",tunnelid=7000+i//2,remip=["211.36.1.5","59.10.1.2"][i%4//2],tunnelip="10.212.134.200",user=["kim","park"][i%4//2],group="vpn-users",duration=1200,sentbyte=5000000,rcvdbyte=900000,reason="") for i in range(2,40)]
V+=[log(3*i,logid="0101039426",type="event",subtype="vpn",level="alert",action="ssl-login-fail",remip="185.220.101.5",user=["admin","vpn","test"][i%3],reason="sslvpn_login_unknown_user") for i in range(20)]
def fg(p,q):
    t=time.time()-T0+100; ok=lambda r:{"http_method":"GET","results":r,"vdom":"root","status":"success","serial":"FGT61F","version":"v7.4.8","build":2795}
    its=lambda n,a,ip,rx,tx,link=True:{"id":n,"name":n,"alias":a,"mac":"0","ip":ip,"mask":24,"link":link,"speed":1000.0,"duplex":1,"tx_packets":1,"rx_packets":1,"tx_bytes":int(tx*t),"rx_bytes":int(rx*t),"tx_errors":0,"rx_errors":0}
    m={"/monitor/system/status":{"model_name":"FortiGate","model_number":"61F","hostname":"FortiGate","log_disk_status":"available"},
     "/monitor/system/resource/usage":{k:[{"current":v,"historical":{"1-hour":{"values":[[int((time.time()-i*180)*1000),max(0,v+R.randint(-3,9))] for i in range(20)]}}}] for k,v in (("cpu",7),("mem",41),("session",1820),("disk",12),("setuprate",23))},
     "/monitor/system/interface":{"wan1":its("wan1","인터넷","203.0.113.10",4.1e6,1.2e6),"internal":its("internal","","10.10.0.1",1.3e6,4.0e6),"dmz":its("dmz","","0.0.0.0",0,0,False)},
     "/monitor/router/ipv4":[{"ip_mask":"0.0.0.0/0","gateway":"203.0.113.1","interface":"wan1","type":"static"}],
     "/monitor/system/sensor-info":[{"id":"t","name":"CPU ON-DIE Temperature","type":"temperature","value":52.0,"alarm":False,"thresholds":{"upper_non_critical":95.0}}],
     "/monitor/system/performance/status":{"cpu":{"cores":[{"user":3,"system":2,"idle":95}]*8}},
     "/monitor/firewall/policy":[{"policyid":0,"active_sessions":0,"bytes":88000,"packets":900,"hit_count":int(4000+t)},{"policyid":1,"active_sessions":1500,"bytes":534459022000,"packets":1,"hit_count":int(90000+3*t),"last_used":int(time.time())},{"policyid":2,"active_sessions":40,"bytes":53445902,"packets":1,"hit_count":552}],
     "/cmdb/firewall/policy":[{"policyid":1,"name":"internal-to-wan","action":"accept","status":"enable","srcintf":[{"name":"internal"}],"dstintf":[{"name":"wan1"}],"logtraffic":"utm","utm-status":"enable","ips-sensor":"default","av-profile":"default"},{"policyid":2,"name":"vip-web","action":"accept","status":"enable","srcintf":[{"name":"wan1"}],"dstintf":[{"name":"internal"}],"logtraffic":"disable","utm-status":"disable","ips-sensor":""}],
     "/cmdb/log/setting":{"fwpolicy-implicit-log":"disable","local-in-deny-unicast":"disable"},"/cmdb/log.syslogd/setting":{"status":"enable","server":"10.0.0.5"},"/cmdb/log.syslogd/filter":{"severity":"warning"},
     "/monitor/license/status":{"ips":{"type":"downloaded_fds_object","status":"licensed","version":"29.00981","last_update":1798300000,"expires":1830000000},"antivirus":{"status":"licensed","version":"92.1","last_update":1798300000}},
     "/monitor/user/banned":[{"ip_address":"45.77.10.4","source":"ips","expires":1798390000}],"/monitor/vpn/ssl":[{"index":0,"user_name":"kim","remote_host":"211.36.1.5","last_login_timestamp":int(T0-3600),"user_group":"vpn-users","two_factor_auth":False,"subsessions":[{"index":0,"mode":"Tunnel","type":"tunnel","aip":"10.212.134.200","in_bytes":52000000,"out_bytes":410000000}]}],
     "/monitor/vpn/ipsec":[{"name":"to-dr","rgwy":"198.51.100.2","proxyid":[{"status":"up"}],"incoming_bytes":14298240,"outgoing_bytes":9},{"name":"to-old","rgwy":"198.51.100.9","proxyid":[{"status":"down"}],"incoming_bytes":0,"outgoing_bytes":0},{"name":"dial_0","parent":"dial","type":"dialup","rgwy":"45.77.10.4","username":"lee","creation_time":900,"incoming_bytes":1000000,"outgoing_bytes":2000000,"proxyid":[{"status":"up","proxy_dst":[{"subnet":"10.10.99.3/255.255.255.255"}]}]}],
     "/monitor/web-ui/state":{"utc_last_reboot":int((time.time()-41*86400)*1000),"admin_using_default_password":False,"model":"FGT61F"},
     "/cmdb/system/interface":[{"name":"wan1","role":"wan","type":"physical","allowaccess":"ping https ssh"},{"name":"internal","role":"lan","type":"hard-switch","allowaccess":"ping https"}],
     "/cmdb/firewall/vip":[{"name":"win-rdp","extip":"203.0.113.20","extport":"3389","mappedip":[{"range":"10.10.135.40"}],"mappedport":"3389","portforward":"enable","protocol":"tcp","status":"enable"}],
     "/cmdb/system/admin":[{"name":"admin","accprofile":"super_admin","two-factor":"disable","trusthost1":"0.0.0.0 0.0.0.0"},{"name":"aiops","accprofile":"read","two-factor":"disable","trusthost1":"10.0.0.5 255.255.255.255"}],
     "/monitor/system/firmware":{"current":{"version":"v7.4.8"},"available":[{"major":7,"minor":4,"patch":9},{"major":7,"minor":6,"patch":4}]},"/monitor/system/available-certificates":[{"name":"portal","valid_to":time.time()+9*86400,"status":"valid","source":"user"}],
     "/monitor/system/config-revision":{"revisions":[{"id":1,"time":time.time()-20*86400}],"current_config_unsaved":False},"/monitor/system/dhcp":[{"ip":"10.10.0.50","mac":"aa:bb:cc:00:11:22","hostname":"phone","interface":"internal"}],
     "/monitor/log/current-disk-usage":{"used_bytes":7e9,"total_bytes":3e10},"/monitor/network/arp":[{"ip":"10.10.0.50"}]*37,
     "/monitor/firewall/session":{"summary":{"session_count":1820,"setup_rate":23},"details":[{"proto":"udp" if i%8<3 else "tcp","saddr":f"10.10.135.{20+i%12}","sport":50000+i,"daddr":DST[i%8],"dport":[7844,7844,53,443][i%8] if i%8<4 else 443,"country":DC[i%8],"sentbyte":1000*i,"rcvdbyte":9000*i,"policyid":1} for i in range(200)]}}
    if p.startswith("/log/disk/"):
        k=p[10:]
        if k=="event/vpn":
            up=(q.get("filter") or [""])[0]
            return ok([v for v in V if not up or v["action"]==up[8:]])
        return ok({"traffic/forward":D,"ips":I}.get(k,[]))
    if p=="/monitor/virtual-wan/health-check": return 403
    return ok(m[p]) if p in m else 404
VMS=[("kr-dash",21),("kr-api",22),("jarvis-01",23),("trans-01",24),("daily-01",25)]; VPC=[("shop-web",31),("shop-db",32)]
seg=lambda n,sub:{"resource_type":"Segment","id":n,"display_name":n,"path":f"/infra/segments/{n}","subnets":[{"gateway_address":sub,"network":sub.replace(".1/",".0/")}]}
def port(base,n,i): u=f"be7666ad-bd2d-4160-a29e-5006{i:08d}"; return {"resource_type":"SegmentPort","id":"default:"+u,"display_name":f"{n}.vmx@{u}","path":f"{base}/ports/default:{u}","attachment":{"id":u}}
SP=[port("/infra/segments/seg-test",n,i) for n,i in VMS]; VP=[{**port("/orgs/default/projects/shop/vpcs/shop-vpc/subnets/app",n,i),"resource_type":"VpcSubnetPort"} for n,i in VPC]
def nsx(p,q):
    L=lambda r:{"results":r,"result_count":len(r)}
    if p=="/policy/api/v1/search/query":
        return L({"SegmentPort":SP,"VpcSubnetPort":VP,"Segment":[seg("seg-test","10.10.135.1/24"),seg("seg-avi-data","10.10.136.1/24")],"VpcSubnet":[{"id":"app","display_name":"app","path":"/orgs/default/projects/shop/vpcs/shop-vpc/subnets/app","ip_addresses":["172.30.1.0/24"]}]}.get(q["query"][0].split(":")[1],[]))
    if p.endswith("/security-policies/app/statistics"):
        return L([{"enforcement_point":"default","statistics":{"results":[{"internal_rule_id":"3052","rule":"/infra/domains/default/security-policies/app/rules/allow-web","hit_count":91234,"byte_count":88000000,"session_count":31},{"internal_rule_id":"2","rule":"default","hit_count":12,"byte_count":900}]}}])
    if p.endswith("/statistics"):
        if NEED_EP and "enforcement_point_path" not in q: return 400
        i=int(unquote(p).split("/")[-2][-8:]); t=time.time()-T0+50; f=1+(i%6)**3
        return {"rx_bytes":{"total":int(t*9e4*f),"dropped":0},"tx_bytes":{"total":int(t*3e4*f),"multicast_broadcast":int(t*900)},"rx_packets":{"total":int(t*90*f),"dropped":0},"tx_packets":{"total":int(t*40*f),"dropped":0},"dropped_by_firewall_packets":{"ipv4":i*3},"dropped_by_security_packets":{"bpdu_filter_dropped":0,"dhcp_client_dropped_ipv4":2,"dhcp_server_dropped_ipv4":0,"spoof_guard_dropped":[{"packet_type":"IPV4","counter":4},{"packet_type":"ARP","counter":0}]},"last_update_timestamp":int(time.time()*1000)}
    if p=="/policy/api/v1/infra/domains/default/security-policies": return L([{"id":"app","display_name":"App","path":"/infra/domains/default/security-policies/app"}])
    if p=="/api/v1/fabric/vifs": return L([{"lport_attachment_id":x["attachment"]["id"],"owner_vm_id":n,"device_key":"4000","mac_address":"00:50:56:00:00:%02x"%i,"device_name":"Network adapter 1","ip_address_info":[{"ip_addresses":[("172.30.1." if (n,i) in VPC else "10.10.135.")+str(i)]}]} for x,(n,i) in zip(SP+VP,VMS+VPC)])
    if p=="/api/v1/fabric/virtual-machines": return L([{"external_id":n,"display_name":n} for n,_ in VMS+VPC])
    return L([])
def srv(port,fn,strip):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(s):
            u=urlparse(s.path); r=fn(u.path[len(strip):],parse_qs(u.query)); c=r if isinstance(r,int) else 200; b=b"{}" if c!=200 else json.dumps(r).encode()
            s.send_response(c); s.send_header("content-length",str(len(b))); s.end_headers(); s.wfile.write(b)
        do_POST=do_GET
        def log_message(s,*a): pass
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1",port),H).serve_forever,daemon=True).start()
if __name__=="__main__":
    srv(9501,fg,"/api/v2"); srv(9502,nsx,""); time.sleep(1e9)
