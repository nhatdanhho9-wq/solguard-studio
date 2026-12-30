use anchor_lang::prelude::*;

declare_id!("SoLGuardBench003B1111111111111111111111111");

#[program]
pub mod supply_add_insecure {
    use super::*;

    pub fn record_deposit(ctx: Context<RecordDeposit>, amount: u64) -> Result<()> {
        ctx.accounts.pool.total_supply += amount;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct RecordDeposit<'info> {
    #[account(mut, has_one = authority)]
    pub pool: Account<'info, PoolState>,
    pub authority: Signer<'info>,
}

#[account]
pub struct PoolState {
    pub authority: Pubkey,
    pub total_supply: u64,
}
