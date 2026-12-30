use anchor_lang::prelude::*;
#[program]
pub mod arith_mul_insecure {
    use super::*;
    pub fn reprice(ctx: Context<UpdateBal>, amount: u64) -> Result<()> {
        ctx.accounts.vault.shares *= amount;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct UpdateBal<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub shares: u64 }
