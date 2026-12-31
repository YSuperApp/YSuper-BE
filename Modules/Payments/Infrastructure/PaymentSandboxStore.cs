using Npgsql;
using YSuper_BE.Modules.Payments.Domain;
namespace YSuper_BE.Modules.Payments.Infrastructure;

// Isolated candidate. No DI, routes, environment secrets or provider are registered.
// DB functions are provisional, verified only against the disposable sandbox schema.
public sealed class PaymentSandboxStore(NpgsqlDataSource source)
{
    private async Task<T> Scalar<T>(string sql,params object[] args)
    {
        await using var cmd=source.CreateCommand(sql);
        foreach(var a in args)cmd.Parameters.AddWithValue(a);
        return (T)(await cmd.ExecuteScalarAsync() ?? throw new InvalidOperationException("Missing result"));
    }
    public Task<string> Create(Guid intent,Guid owner,Guid trip,long amountVnd)=>
        Scalar<string>("select payment_sandbox.create_intent($1,$2,$3,$4)",intent,owner,trip,amountVnd);
    public async Task<string> OnProof(SandboxProof proof,byte[] signature,byte[] fixtureKey,DateTimeOffset now)
    {
        if(!proof.Verify(fixtureKey,signature,now))return "denied";
        return await Scalar<string>("select payment_sandbox.settle($1,$2,$3,$4)",
            proof.EventId,proof.IntentId,proof.AmountVnd,proof.Outcome);
    }
    public Task<string> Refund(Guid intent,Guid owner,Guid operation,long amountVnd,Guid actor,bool fixtureOperator)=>
        !fixtureOperator||actor==Guid.Empty?Task.FromResult("denied"):
        Scalar<string>("select payment_sandbox.refund($1,$2,$3,$4,$5)",intent,owner,operation,amountVnd,actor);
    public Task<string> Cancel(Guid intent,Guid owner)=>Scalar<string>("select payment_sandbox.cancel_intent($1,$2)",intent,owner);
}
