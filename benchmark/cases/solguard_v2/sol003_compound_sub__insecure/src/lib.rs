use anchor_lang::prelude::*;
#[program]
pub mod arith_compound_insecure {
    use super::*;
    pub fn withdraw(ctx: Context<UpdateBal>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance -= amount;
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
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
