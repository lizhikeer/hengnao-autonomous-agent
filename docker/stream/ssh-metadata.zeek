# 只在 TCP 连接完成握手时写出一条连接元数据，目的地址归到本机登记地址。
# 启动时由 BPF 限定本机 SSH 的无载荷包。S1 表示连接已建立，不代表登录成功。
global sink: file;
global host_ip: string;

event zeek_init()
    {
    host_ip = getenv("SSH_ASSET_IP");
    sink = open_for_append("/out/conn.log");
    set_buf(sink, F);
    }

event connection_established(c: connection)
    {
    if ( c$id$resp_p != 22/tcp )
        return;
    local src = c$id$orig_h;
    if ( is_v6_addr(src) )
        src = subnet_to_addr(mask_addr(src, 64));
    else if ( src !in 10.0.0.0/8 && src !in 172.16.0.0/12 && src !in 192.168.0.0/16 )
        src = subnet_to_addr(mask_addr(src, 24));
    print sink, fmt("{\"ts\":%.6f,\"uid\":\"%s\",\"id.orig_h\":\"%s\",\"id.orig_p\":%d,\"id.resp_h\":\"%s\",\"id.resp_p\":22,\"proto\":\"tcp\",\"conn_state\":\"S1\"}",
                    time_to_double(c$start_time), c$uid, src, port_to_count(c$id$orig_p), host_ip);
    }
