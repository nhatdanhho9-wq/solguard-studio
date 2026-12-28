use anchor_lang::prelude::*;
#[program]
pub mod vault_mut_secure {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_sub(amount).unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
