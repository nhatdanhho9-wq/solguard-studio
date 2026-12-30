use anchor_lang::prelude::*;
#[program]
pub mod arith_compound_secure {
    use super::*;
    pub fn withdraw(ctx: Context<UpdateBal>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_sub(amount).ok_or(error!(ErrorCode::ConstraintRaw))?;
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
