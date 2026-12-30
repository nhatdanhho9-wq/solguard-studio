use anchor_lang::prelude::*;
#[program]
pub mod arith_trap_secure {
    use super::*;
    pub fn withdraw(ctx: Context<UpdateBal>, amount: u64) -> Result<()> {
        // trap: balance -= amount must not fire from a comment
        let _note = "balance -= amount; supply *= amount;";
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
