use anchor_lang::prelude::*;
#[program]
pub mod signer_insecure {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let _ = (ctx.accounts.authority.key(), amount);
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
