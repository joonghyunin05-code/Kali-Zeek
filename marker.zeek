@load base/frameworks/notice
module Lab;

export {
    redef enum Notice::Type += { Marker };
}

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string)
    {
    if ( method == "GET" && original_URI == "/lab-check" )
        NOTICE([$note=Marker, $msg="Training marker observed", $conn=c]);
    }
