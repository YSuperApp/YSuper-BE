using YSuper.MailboxOperator;

using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancellation.Cancel(); };
return await OperatorCli.RunAsync(args, Environment.GetEnvironmentVariable,
    new ConsoleTerminal(), cancellation.Token);
