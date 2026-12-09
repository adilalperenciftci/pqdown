#!/usr/bin/env escript
%%! -noshell
-mode(compile).

main([PortText, CA]) ->
    application:ensure_all_started(ssl),
    Port = list_to_integer(PortText),
    Options = [{cacertfile, CA}, {verify, verify_peer},
               {server_name_indication, "localhost"},
               {versions, ['tlsv1.3', 'tlsv1.2']}, {active, false}],
    case ssl:connect("127.0.0.1", Port, Options, 5000) of
        {ok, Socket} ->
            io:format("~p~n", [ssl:connection_information(Socket, [protocol])]),
            ssl:close(Socket);
        {error, Reason} ->
            io:format(standard_error, "~p~n", [Reason]),
            halt(1)
    end.
