use anchor_lang::prelude::*;

declare_id!("SoLGuardBench003A1111111111111111111111111");

#[program]
pub mod staking_mul_insecure {
    use super::*;

    pub fn accrue_reward(ctx: Context<AccrueReward>, rate: u64) -> Result<()> {
        let stake = &mut ctx.accounts.stake_account;
        stake.reward_owed = stake.shares * rate;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct AccrueReward<'info> {
    #[account(mut, has_one = authority)]
    pub stake_account: Account<'info, StakeState>,
    pub authority: Signer<'info>,
}

#[account]
pub struct StakeState {
    pub authority: Pubkey,
    pub shares: u64,
    pub reward_owed: u64,
}
