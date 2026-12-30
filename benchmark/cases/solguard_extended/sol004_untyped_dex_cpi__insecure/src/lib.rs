use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke;

declare_id!("SoLGuardBench004A1111111111111111111111111");

#[program]
pub mod untyped_dex_insecure {
    use super::*;

    pub fn route_swap(ctx: Context<RouteSwap>, data: Vec<u8>) -> Result<()> {
        let ix = Instruction {
            program_id: ctx.accounts.dex_program.key(),
            accounts: vec![],
            data,
        };
        invoke(&ix, &[ctx.accounts.payer.to_account_info()])?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct RouteSwap<'info> {
    pub payer: Signer<'info>,
    /// CHECK: untyped dex program allows arbitrary CPI spoofing
    pub dex_program: UncheckedAccount<'info>,
}
