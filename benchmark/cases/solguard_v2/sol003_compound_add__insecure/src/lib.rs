use anchor_lang::prelude::*;
#[program]
pub mod arith_add_insecure {
    use super::*;
    pub fn deposit(ctx: Context<UpdateBal>, amount: u64) -> Result<()> {
        ctx.accounts.vault.total_deposits += amount;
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
pub struct VaultState { pub authority: Pubkey, pub total_deposits: u64 }
