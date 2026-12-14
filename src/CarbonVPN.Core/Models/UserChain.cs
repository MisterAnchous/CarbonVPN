namespace CarbonVPN.Core.Models;

// Immutable catalog identities only. No raw proxy data or provider-supplied dependencies.
public sealed record UserChain(string Id, string FirstId, string ExitId);
