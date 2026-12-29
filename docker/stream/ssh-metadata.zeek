# 只在 TCP 连接完成握手时写出一条连接元数据，目的地址归到本机登记地址。
# 启动时由 BPF 限定本机 SSH 的无载荷包。S1 表示连接已建立，不代表登录成功。
global sink: file;
global host_ip: string;

event zeek_init()
    {
    if ( getenv("SSH_FILTER_PIPE") != "1" )
        {
        terminate();
        return;
        }
    host_ip = getenv("SSH_ASSET_IP");
    # 父进程通过匿名管道读取，完成来源分组和脱敏后才写 conn.log。
    sink = open("/dev/stdout");
    set_buf(sink, F);
    }

event connection_established(c: connection)
    {
    if ( c$id$resp_p != 22/tcp )
        return;
    print sink, fmt("{\"ts\":%.6f,\"uid\":\"%s\",\"id.orig_h\":\"%s\",\"id.orig_p\":%d,\"id.resp_h\":\"%s\",\"id.resp_p\":22,\"proto\":\"tcp\",\"conn_state\":\"S1\"}",
                    time_to_double(c$start_time), c$uid, c$id$orig_h, port_to_count(c$id$orig_p), host_ip);
    }
