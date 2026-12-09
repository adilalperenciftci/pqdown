#!/usr/bin/env escript
main([PortText, Cert, Key]) ->
    application:ensure_all_started(ssl),
    Port = list_to_integer(PortText),
    {ok, Listener} = ssl:listen(Port, [binary, {ip, {127,0,0,1}}, {reuseaddr, true},
        {certfile, Cert}, {keyfile, Key}, {versions, ['tlsv1.3','tlsv1.2']}]),
    accept(Listener).

accept(Listener) ->
    {ok, Socket} = ssl:transport_accept(Listener),
    spawn(fun() ->
        case ssl:handshake(Socket, 5000) of
            {ok, Secure} -> timer:sleep(500), ssl:close(Secure);
            _ -> ssl:close(Socket)
        end
    end),
    accept(Listener).
