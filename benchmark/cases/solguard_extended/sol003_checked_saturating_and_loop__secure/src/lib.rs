use anchor_lang::prelude::*;

declare_id!("SoLGuardBench003C1111111111111111111111111");

#[program]
pub mod checked_math_secure {
    use super::*;

    pub fn settle_rewards(ctx: Context<SettleRewards>, amount: u64, rounds: u8) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        let mut idx: u8 = 0;
        while idx < rounds {
            idx = idx + 1;
        }
        vault.balance = vault
            .balance
            .checked_add(amount)
            .ok_or(error!(ErrorCode::ConstraintRaw))?;
        vault.reward_points = vault.reward_points.saturating_add(amount);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SettleRewards<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, RewardVault>,
    pub authority: Signer<'info>,
}

#[account]
pub struct RewardVault {
    pub authority: Pubkey,
    pub balance: u64,
    pub reward_points: u64,
}
